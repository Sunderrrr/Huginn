//! `POST /api/worker/tasks/{id}/result` — task result submission.

use axum::extract::{OriginalUri, Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::ApiError;
use crate::models::task::SubmitResult;
use crate::models::TaskStatus;

use super::{
    current_worker, db_err, enforce_body_size, enforce_tls, read_json_body, result_body_cap,
    WorkerState,
};

/// Pydantic `TaskResultSubmit` per-field bound (2× the truncation cap).
const MAX_RESULT_FIELD_CHARS: usize = 2_097_152;

/// `TaskResultSubmit`.
#[derive(Debug, Clone, Deserialize)]
pub struct TaskResultSubmit {
    pub status: TaskStatus,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub stdout: Option<String>,
    #[serde(default)]
    pub stderr: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// Retry counter of the attempt that produced this result.
    #[serde(default)]
    pub attempt: Option<i32>,
}

impl TaskResultSubmit {
    fn validate(&self) -> Result<(), ApiError> {
        if !matches!(
            self.status,
            TaskStatus::Succeeded | TaskStatus::Failed | TaskStatus::Timeout
        ) {
            return Err(ApiError::unprocessable_entity(
                "status must be succeeded, failed or timeout",
            ));
        }
        if let Some(attempt) = self.attempt {
            if attempt < 0 {
                return Err(ApiError::unprocessable_entity(
                    "attempt must be non-negative",
                ));
            }
        }
        for (field, value) in [
            ("stdout", &self.stdout),
            ("stderr", &self.stderr),
            ("error", &self.error),
        ] {
            if let Some(v) = value {
                if v.chars().count() > MAX_RESULT_FIELD_CHARS {
                    return Err(ApiError::unprocessable_entity(format!(
                        "{field} must be at most {MAX_RESULT_FIELD_CHARS} characters"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// `POST /api/worker/tasks/{id}/result` — record a task result (204).
pub(super) async fn submit_task_result(
    State(state): State<WorkerState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    body: axum::body::Body,
) -> Result<StatusCode, ApiError> {
    enforce_tls(&headers, &uri, &state.config)?;
    // Authenticate BEFORE the path shape and the payload (same rule as the
    // heartbeat): an unauthenticated caller always gets 401/403, never a 422
    // about its task id or a 400 about its own body.
    let vm = current_worker(&state, &headers).await?;
    let task_id: Uuid = task_id
        .parse()
        .map_err(|_| ApiError::unprocessable_entity("task id must be a valid UUID"))?;
    let body_cap = result_body_cap(&state.config);
    enforce_body_size(&headers, body_cap)?;
    let body: TaskResultSubmit = read_json_body(body, body_cap).await?;
    body.validate()?;

    let res = SubmitResult {
        task_id,
        vm_id: vm.id,
        status: body.status,
        exit_code: body.exit_code,
        stdout: body.stdout.clone(),
        stderr: body.stderr.clone(),
        error: body.error.clone(),
        output_cap_bytes: state.config.max_output_bytes,
    };
    let outcome = crate::models::task::submit_result_for_attempt(&state.pool, res, body.attempt)
        .await
        .map_err(db_err)?;
    let Some(outcome) = outcome else {
        return Err(ApiError::not_found("task not found for this worker"));
    };
    let task = outcome.task;
    let changed = outcome.changed;

    // The result is committed (the data layer commits per call): now wake
    // anyone blocked in wait_for_terminal (e.g. an agent that called
    // /tasks/{id}/wait or an execute with wait=true). A replay still wakes
    // waiters; it has no external side effect.
    state.events.notify(&task_id.to_string());
    if changed {
        // A result that re-queues the task (status=pending) makes it claimable
        // again — wake this VM's parked long-polls too. The Python port gets
        // this from `notify_queue_on_commit` at task creation; the wake is only
        // valid once the re-queued row is committed, which it now is.
        if task.status == TaskStatus::Pending {
            state.events.notify_queue_on_commit(&vm.id.to_string());
        }
        // Push a live hint to connected dashboards (events.publish({"type":
        // "tasks"}) in Python) and notify external integrations on failure.
        state.bus.publish_hint("tasks");
        if matches!(
            task.status,
            crate::models::enums::TaskStatus::Failed
                | crate::models::enums::TaskStatus::Timeout
                | crate::models::enums::TaskStatus::DeadLetter
        ) {
            crate::services::notifications::notify_task_failure(&state.pool, &vm, &task).await;
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::super::router;
    use super::super::testing::*;
    use super::*;
    use serde_json::json;
    use tower::ServiceExt;

    #[test]
    fn result_fields_are_capped_at_two_mebibytes() {
        let mut body = TaskResultSubmit {
            status: TaskStatus::Succeeded,
            exit_code: Some(0),
            stdout: Some("ok".into()),
            stderr: None,
            error: None,
            attempt: None,
        };
        assert!(body.validate().is_ok());
        body.stdout = Some("x".repeat(MAX_RESULT_FIELD_CHARS + 1));
        assert!(body.validate().is_err());
    }

    #[test]
    fn result_accepts_only_the_statuses_the_worker_sends() {
        let body = |status| TaskResultSubmit {
            status,
            exit_code: None,
            stdout: None,
            stderr: None,
            error: None,
            attempt: None,
        };
        for status in [
            TaskStatus::Succeeded,
            TaskStatus::Failed,
            TaskStatus::Timeout,
        ] {
            assert!(
                body(status).validate().is_ok(),
                "{status:?} must be accepted"
            );
        }
        for status in [
            TaskStatus::Pending,
            TaskStatus::Dispatched,
            TaskStatus::Running,
            TaskStatus::DeadLetter,
            TaskStatus::Cancelled,
        ] {
            let err = body(status).validate().unwrap_err();
            assert_eq!(
                err.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{status:?} must be refused as 422"
            );
        }
    }

    #[tokio::test]
    async fn malformed_task_id_without_credentials_is_401() {
        let app = router(test_state(false));
        let response = app
            .oneshot(json_request(
                "POST",
                "/api/worker/tasks/not-a-uuid/result",
                json!({"status": "succeeded"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "authentication must run before the task id is parsed"
        );
    }

    #[tokio::test]
    async fn replayed_failure_result_notifies_once() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let server = crate::services::notifications::testing::MockWebhook::start();
        crate::models::setting::upsert(
            &pool,
            crate::models::setting::SettingValues {
                notifications_enabled: true,
                generic_webhook_url: Some(server.url("/hook")),
                notify_task_failure: true,
                ..Default::default()
            },
        )
        .await
        .expect("settings");

        let config = crate::config::Config {
            require_tls: false,
            ..crate::config::Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        let secret = "s3cret";
        let mut vm_new =
            crate::models::vm::VmNew::new("worker-1", crate::models::WorkerArch::Amd64);
        vm_new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, vm_new).await.expect("vm");
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");
        let task = crate::models::task::create_uninstall_task(&pool, vm.id, "system")
            .await
            .expect("task");
        crate::models::task::claim_next_task(&pool, vm.id)
            .await
            .expect("claim")
            .task
            .expect("task claimed");

        let make_request = || {
            let mut request = json_request(
                "POST",
                &format!("/api/worker/tasks/{}/result", task.id),
                json!({"status": "failed", "exit_code": 1, "error": "boom"}),
            );
            request
                .headers_mut()
                .insert("x-worker-id", vm.id.to_string().parse().unwrap());
            request
                .headers_mut()
                .insert("x-worker-secret", secret.parse().unwrap());
            request
        };

        let first = app.clone().oneshot(make_request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::NO_CONTENT);
        let replay = app.oneshot(make_request()).await.unwrap();
        assert_eq!(replay.status(), StatusCode::NO_CONTENT);

        let requests = server.requests();
        assert_eq!(
            requests.len(),
            1,
            "a replayed failure result must not notify the webhook again"
        );
        let payload: serde_json::Value = serde_json::from_str(&requests[0].body).unwrap();
        assert_eq!(payload["event"], "task_failure");
    }

    #[tokio::test]
    async fn stale_attempt_result_never_overwrites_the_current_attempt() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let config = crate::config::Config {
            require_tls: false,
            ..crate::config::Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());
        let secret = "s3cret";
        let mut new =
            crate::models::vm::VmNew::new("worker-stale", crate::models::WorkerArch::Amd64);
        new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, new).await.expect("vm");
        let vm = crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");
        let task = crate::models::task::create_uninstall_task(&pool, vm.id, "system")
            .await
            .expect("task");
        let next_task = || {
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/worker/tasks/next?wait=0")
                .header("x-forwarded-proto", "https")
                .header("x-worker-id", vm.id.to_string())
                .header("x-worker-secret", secret)
                .body(axum::body::Body::empty())
                .unwrap()
        };

        let first_response = app.clone().oneshot(next_task()).await.unwrap();
        assert_eq!(first_response.status(), StatusCode::OK);
        let first = body_json(first_response).await;
        assert_eq!(first["id"], json!(task.id.to_string()));
        assert_eq!(first["attempt"], json!(0));

        let post = |body: serde_json::Value| {
            let mut request = json_request(
                "POST",
                &format!("/api/worker/tasks/{}/result", task.id),
                body,
            );
            request
                .headers_mut()
                .insert("x-worker-id", vm.id.to_string().parse().unwrap());
            request
                .headers_mut()
                .insert("x-worker-secret", secret.parse().unwrap());
            request
        };
        let stale_attempt = first["attempt"].clone();

        // The task is requeued after its timeout; the old attempt's result
        // arrives while no attempt is in progress.
        sqlx::query(
            "UPDATE tasks SET status = 'pending'::task_status, dispatched_at = NULL, \
             retries = retries + 1, updated_at = now() WHERE id = $1",
        )
        .bind(task.id)
        .execute(&pool)
        .await
        .expect("requeue");
        let response = app
            .clone()
            .oneshot(post(json!({"status": "failed", "attempt": stale_attempt})))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let row = crate::models::task::get_by_id(&pool, task.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, TaskStatus::Pending, "a stale result is ignored");
        assert!(row.error.is_none());

        // The task is claimed again (attempt 2, retries = 1).
        let second_response = app.clone().oneshot(next_task()).await.unwrap();
        assert_eq!(second_response.status(), StatusCode::OK);
        let second = body_json(second_response).await;
        assert_eq!(second["id"], json!(task.id.to_string()));
        assert_eq!(second["attempt"], json!(1));
        let current_attempt = second["attempt"].clone();
        let response = app
            .clone()
            .oneshot(post(
                json!({"status": "succeeded", "stdout": "old", "attempt": stale_attempt}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let row = crate::models::task::get_by_id(&pool, task.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.status,
            TaskStatus::Dispatched,
            "the old attempt must not finish the new one"
        );
        assert!(row.stdout.is_none());

        let response = app
            .oneshot(post(
                json!({"status": "succeeded", "stdout": "new", "attempt": current_attempt}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let row = crate::models::task::get_by_id(&pool, task.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, TaskStatus::Succeeded);
        assert_eq!(row.stdout.as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn result_rejects_oversized_chunked_bodies() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let config = crate::config::Config {
            require_tls: false,
            max_output_bytes: 1024,
            ..crate::config::Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());
        let secret = "s3cret";
        let mut new = crate::models::vm::VmNew::new("worker-big", crate::models::WorkerArch::Amd64);
        new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, new).await.expect("vm");
        let vm = crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");

        let (mut request, bytes_read) = crate::routes::worker::testing::chunked_request(
            "POST",
            &format!("/api/worker/tasks/{}/result", uuid::Uuid::new_v4()),
            40,
            2048,
        );
        request
            .headers_mut()
            .insert("x-worker-id", vm.id.to_string().parse().unwrap());
        request
            .headers_mut()
            .insert("x-worker-secret", secret.parse().unwrap());
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            bytes_read.load(std::sync::atomic::Ordering::SeqCst) < 40 * 2048,
            "the handler must stop reading once the result cap is crossed"
        );
    }
}
