//! `POST /api/worker/heartbeat` — liveness + version report, and the
//! best-effort auto-update task creation it triggers.

use axum::extract::{OriginalUri, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::ApiError;
use crate::models::enums::ExecMode;
use crate::models::task::UpdateTaskNew;
use crate::models::vm::{VmPatch, VM};
use crate::models::VMState;

use super::{
    current_worker, db_err, enforce_body_size, enforce_tls, read_json_body, validate_ip_literal,
    WorkerState,
};

/// `HeartbeatRequest`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct HeartbeatRequest {
    #[serde(default)]
    pub worker_version: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    /// The Obscura engine version installed on the node (migrations/0009).
    /// `Some(None)` = the node reports NO engine; `None` = the field was not
    /// sent at all (a worker that predates the report) — the stored state is
    /// then left untouched instead of being overwritten with "not installed".
    /// The engine lives on the worker's filesystem, so this is the only way
    /// for the hub (and the dashboard) to know whether the node can run
    /// browser steps.
    #[serde(default, deserialize_with = "deserialize_some")]
    pub browser_engine_version: Option<Option<String>>,
    /// Detailed OS identity. Missing means an older worker and preserves the
    /// existing value; the value is validated using enrollment's constraints.
    #[serde(default)]
    pub os_info: Option<serde_json::Value>,
    /// Local max exec mode ceiling from worker.json. Only known modes are
    /// stored; an invalid value is ignored and preserves the previous report.
    #[serde(default)]
    pub max_exec_mode: Option<String>,
}

/// Distinguish an absent field (`None`) from an explicit `null`
/// (`Some(None)`) — see [`HeartbeatRequest::browser_engine_version`].
fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

impl HeartbeatRequest {
    /// Known local ceiling reported by the worker; unknown values are ignored.
    /// This value is displayed only and never used to authorize a task.
    fn reported_max_exec_mode(&self) -> Option<ExecMode> {
        match self.max_exec_mode.as_deref() {
            Some("whitelist") => Some(ExecMode::Whitelist),
            Some("custom") => Some(ExecMode::Custom),
            Some("unrestricted") => Some(ExecMode::Unrestricted),
            _ => None,
        }
    }

    fn validate(&self) -> Result<(), ApiError> {
        if let Some(v) = &self.worker_version {
            if v.chars().count() > 64 {
                return Err(ApiError::unprocessable_entity(
                    "worker_version must be at most 64 characters",
                ));
            }
        }
        if let Some(ip) = &self.ip_address {
            if ip.chars().count() > 64 {
                return Err(ApiError::unprocessable_entity(
                    "ip_address must be at most 64 characters",
                ));
            }
            validate_ip_literal(ip)?;
        }
        if let Some(Some(v)) = &self.browser_engine_version {
            // A version tag: printable ASCII, bounded (it is stored and
            // shown in the dashboard).
            if v.is_empty() || v.chars().count() > 64 {
                return Err(ApiError::unprocessable_entity(
                    "browser_engine_version must be 1-64 characters",
                ));
            }
            if !v.chars().all(|c| ('\x21'..='\x7e').contains(&c)) {
                return Err(ApiError::unprocessable_entity(
                    "browser_engine_version must be printable ASCII without spaces",
                ));
            }
        }
        if let Some(os_info) = &self.os_info {
            super::validate_os_info(os_info)?;
        }
        Ok(())
    }
}

/// `HeartbeatResponse`.
#[derive(Debug, Clone, Serialize)]
pub struct HeartbeatResponse {
    pub target_worker_version: String,
    pub exec_mode: String,
    pub allowed_release_domains: Vec<String>,
}

/// `POST /api/worker/heartbeat` — worker liveness + version report; returns
/// the desired target version.
pub(super) async fn heartbeat(
    State(state): State<WorkerState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<impl IntoResponse, ApiError> {
    enforce_tls(&headers, &uri, &state.config)?;
    // Authenticate BEFORE parsing the payload: an unauthenticated caller
    // must get 401/403 whatever it sends, never a 400 that tells it the
    // endpoint is alive and which part of its body was wrong.
    let mut vm = current_worker(&state, &headers).await?;
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let body: HeartbeatRequest = read_json_body(body, state.config.max_body_bytes).await?;
    body.validate()?;

    // Recover from OFFLINE on a fresh heartbeat. The conditional transition
    // loses if the VM was revoked in the meantime or another heartbeat won the
    // transition.
    if vm.state == VMState::Offline {
        match crate::models::vm::mark_recovered(&state.pool, vm.id)
            .await
            .map_err(db_err)?
        {
            Some(recovered) => {
                vm = recovered;
                crate::services::notifications::notify_vm_recovered(&state.pool, &vm).await;
            }
            None => {
                let Some(current) = crate::models::vm::get_by_id(&state.pool, vm.id)
                    .await
                    .map_err(db_err)?
                else {
                    return Err(ApiError::forbidden("worker not approved"));
                };
                if !matches!(current.state, VMState::Active | VMState::Offline) {
                    return Err(ApiError::forbidden("worker not approved"));
                }
                vm = current;
            }
        }
    }

    if crate::models::vm::update_heartbeat(&state.pool, vm.id, Utc::now())
        .await
        .map_err(db_err)?
        .is_none()
    {
        return Err(ApiError::forbidden("worker not approved"));
    }
    if let Some(mode) = body.reported_max_exec_mode() {
        if crate::models::vm::update_max_exec_mode(&state.pool, vm.id, mode, Utc::now())
            .await
            .map_err(db_err)?
            .is_none()
        {
            return Err(ApiError::forbidden("worker not approved"));
        }
    }
    // The engine state the worker reports (migrations/0009): a node with no
    // engine reports an explicit null, which the dashboard shows as "not
    // installed". A worker that does not report at all leaves the stored
    // state untouched (the field is absent).
    if let Some(reported) = &body.browser_engine_version {
        if crate::models::vm::update_browser_engine_state(
            &state.pool,
            vm.id,
            reported.as_deref(),
            Utc::now(),
        )
        .await
        .map_err(db_err)?
        .is_none()
        {
            return Err(ApiError::forbidden("worker not approved"));
        }
    }
    if (body.worker_version.is_some() || body.ip_address.is_some() || body.os_info.is_some())
        && crate::models::vm::update(
            &state.pool,
            vm.id,
            VmPatch {
                worker_version: body.worker_version.clone(),
                ip_address: body.ip_address.clone(),
                os_info: body.os_info.clone(),
                ..Default::default()
            },
        )
        .await
        .map_err(db_err)?
        .is_none()
    {
        return Err(ApiError::forbidden("worker not approved"));
    }
    let row = crate::models::setting::get_settings_row(&state.pool)
        .await
        .map_err(db_err)?;
    let (target, allowed_domains) = match &row {
        Some(row) => (
            row.target_worker_version.clone(),
            row.allowed_release_domains_vec(),
        ),
        None => (state.config.target_worker_version.clone(), Vec::new()),
    };

    // Auto-update: if enabled and the worker is on a different version, queue an
    // update task (unless one is already in flight). Best-effort — never blocks
    // or fails the heartbeat.
    if let Some(row) = &row {
        if row.auto_update_enabled {
            if let Some(worker_version) = &body.worker_version {
                if *worker_version != target {
                    if crate::services::versioning::is_downgrade(&target, worker_version) {
                        tracing::debug!(
                            vm_id = %vm.id,
                            worker_version = %worker_version,
                            target_version = %target,
                            "auto-update skipped: the target is older than the worker"
                        );
                    } else {
                        auto_queue_update(&state, &vm, &target, row, &allowed_domains).await;
                    }
                }
            }
        }
    }

    Ok(Json(HeartbeatResponse {
        target_worker_version: target,
        exec_mode: vm.exec_mode.as_str().to_owned(),
        allowed_release_domains: allowed_domains,
    }))
}

/// Best-effort auto-update task creation (never fails the heartbeat).
async fn auto_queue_update(
    state: &WorkerState,
    vm: &VM,
    target: &str,
    row: &crate::models::setting::Setting,
    allowed_domains: &[String],
) {
    let result: Result<(), String> = async {
        if crate::models::task::has_inflight_update(&state.pool, vm.id)
            .await
            .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
        if crate::models::task::has_recent_failed_auto_update(&state.pool, vm.id, target)
            .await
            .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
        let urls = crate::services::versioning::build_release_urls(
            &row.target_release_repo,
            target,
            vm.arch,
            crate::services::versioning::WorkerOs::from_vm(vm),
            allowed_domains,
        )?;
        let new = UpdateTaskNew {
            vm_id: vm.id,
            target_version: target.to_owned(),
            urls,
            created_by: "auto-update".to_owned(),
        };
        crate::models::task::create_update_task(&state.pool, new)
            .await
            .map_err(|e| e.to_string())?;
        // The task is committed and visible: now the wake may fire.
        state.events.notify_queue_on_commit(&vm.id.to_string());
        Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::warn!("auto-update for vm {} failed: {}", vm.id, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::WorkerArch;

    #[test]
    fn heartbeat_validation_requires_ip_literals() {
        let ok = HeartbeatRequest {
            worker_version: Some("v1.2.3".into()),
            ip_address: Some("192.168.1.9".into()),
            browser_engine_version: None,
            os_info: None,
            max_exec_mode: None,
        };
        assert!(ok.validate().is_ok());
        let bad = HeartbeatRequest {
            worker_version: None,
            ip_address: Some("<script>".into()),
            browser_engine_version: None,
            os_info: None,
            max_exec_mode: None,
        };
        assert!(bad.validate().is_err());
    }

    /// The engine state is only trusted when it is a printable, bounded
    /// version tag.
    #[test]
    fn heartbeat_validation_checks_the_engine_version() {
        let ok = HeartbeatRequest {
            worker_version: None,
            ip_address: None,
            browser_engine_version: Some(Some("v0.2.5".into())),
            os_info: None,
            max_exec_mode: None,
        };
        assert!(ok.validate().is_ok());
        // Explicitly "no engine" is valid.
        let none = HeartbeatRequest {
            worker_version: None,
            ip_address: None,
            browser_engine_version: Some(None),
            os_info: None,
            max_exec_mode: None,
        };
        assert!(none.validate().is_ok());
        // A version with a space or a control character is refused.
        let bad = HeartbeatRequest {
            worker_version: None,
            ip_address: None,
            browser_engine_version: Some(Some("v0.2.5\nrm -rf /".into())),
            os_info: None,
            max_exec_mode: None,
        };
        assert!(bad.validate().is_err());
        let empty = HeartbeatRequest {
            worker_version: None,
            ip_address: None,
            browser_engine_version: Some(Some(String::new())),
            os_info: None,
            max_exec_mode: None,
        };
        assert!(empty.validate().is_err());
    }

    #[test]
    fn heartbeat_validation_bounds_every_reported_field() {
        let too_long_version = HeartbeatRequest {
            worker_version: Some("v".repeat(65)),
            ..Default::default()
        };
        assert!(too_long_version.validate().is_err());

        let too_long_engine = HeartbeatRequest {
            browser_engine_version: Some(Some("v".repeat(65))),
            ..Default::default()
        };
        assert!(too_long_engine.validate().is_err());

        let nested_os_info = HeartbeatRequest {
            os_info: Some(serde_json::json!({"nested": ["x".repeat(5000)]})),
            ..Default::default()
        };
        assert!(
            nested_os_info.validate().is_err(),
            "nested os_info must respect a total bound"
        );
    }

    #[test]
    fn heartbeat_parses_only_known_max_exec_modes() {
        let known = |raw: &str| HeartbeatRequest {
            max_exec_mode: Some(raw.into()),
            ..Default::default()
        };
        assert_eq!(
            known("whitelist").reported_max_exec_mode(),
            Some(ExecMode::Whitelist)
        );
        assert_eq!(
            known("custom").reported_max_exec_mode(),
            Some(ExecMode::Custom)
        );
        assert_eq!(
            known("unrestricted").reported_max_exec_mode(),
            Some(ExecMode::Unrestricted)
        );
        assert_eq!(known("root").reported_max_exec_mode(), None);
        assert_eq!(HeartbeatRequest::default().reported_max_exec_mode(), None);
    }

    #[test]
    fn heartbeat_accepts_bounded_os_details_and_rejects_invalid_shapes() {
        let valid = HeartbeatRequest {
            os_info: Some(serde_json::json!({
                "os": "windows",
                "arch": "amd64",
                "system": "Windows 11 Pro · 24H2 (build 26100)"
            })),
            ..Default::default()
        };
        assert!(valid.validate().is_ok());

        let invalid = HeartbeatRequest {
            os_info: Some(serde_json::json!([])),
            ..Default::default()
        };
        assert!(invalid.validate().is_err());

        let too_long = HeartbeatRequest {
            os_info: Some(serde_json::json!({"system": "x".repeat(257)})),
            ..Default::default()
        };
        assert!(too_long.validate().is_err());
    }

    // ---- release URLs ------------------------------------------------------

    #[test]
    fn release_urls_match_the_python_builder() {
        let domains = vec!["github.com".into(), "objects.githubusercontent.com".into()];
        let urls = crate::services::versioning::build_release_urls(
            "example/huginn",
            "v1.2.3",
            WorkerArch::Amd64,
            crate::services::versioning::WorkerOs::Linux,
            &domains,
        )
        .unwrap();
        assert_eq!(
            urls["binary_url"],
            "https://github.com/example/huginn/releases/download/v1.2.3/huginn-worker-linux-amd64"
        );
        assert_eq!(
            urls["checksums_url"],
            "https://github.com/example/huginn/releases/download/v1.2.3/checksums.txt"
        );
        assert_eq!(urls["asset_name"], "huginn-worker-linux-amd64");
        assert_eq!(urls["version"], "v1.2.3");

        let windows = crate::services::versioning::build_release_urls(
            "example/huginn",
            "v1.2.3",
            WorkerArch::Amd64,
            crate::services::versioning::WorkerOs::Windows,
            &domains,
        )
        .unwrap();
        assert_eq!(
            windows["binary_url"],
            "https://github.com/example/huginn/releases/download/v1.2.3/huginn-worker-windows-amd64.exe"
        );
        assert_eq!(windows["asset_name"], "huginn-worker-windows-amd64.exe");

        let self_hosted = crate::services::versioning::build_release_urls(
            "https://hub.example.com/dist/",
            "v2.0.0",
            WorkerArch::Arm64,
            crate::services::versioning::WorkerOs::Linux,
            &["hub.example.com".into()],
        )
        .unwrap();
        assert_eq!(
            self_hosted["binary_url"],
            "https://hub.example.com/dist/huginn-worker-linux-arm64"
        );

        let windows_self_hosted = crate::services::versioning::build_release_urls(
            "https://hub.example.com/dist/",
            "v2.0.0",
            WorkerArch::Amd64,
            crate::services::versioning::WorkerOs::Windows,
            &["hub.example.com".into()],
        )
        .unwrap();
        assert_eq!(
            windows_self_hosted["binary_url"],
            "https://hub.example.com/dist/huginn-worker-windows-amd64.exe"
        );
        assert_eq!(
            self_hosted["checksums_url"],
            "https://hub.example.com/dist/checksums.txt"
        );
    }

    #[test]
    fn release_urls_enforce_the_allowlist_and_shapes() {
        let domains = vec!["github.com".into()];
        assert!(crate::services::versioning::build_release_urls(
            "example/huginn",
            "v1.2.3",
            WorkerArch::Amd64,
            crate::services::versioning::WorkerOs::Linux,
            &domains
        )
        .is_ok());
        assert!(
            crate::services::versioning::build_release_urls(
                "example/huginn",
                "v1.2.3;rm -rf",
                WorkerArch::Amd64,
                crate::services::versioning::WorkerOs::Linux,
                &domains
            )
            .is_err(),
            "metacharacters in version"
        );
        assert!(
            crate::services::versioning::build_release_urls(
                "../etc/passwd",
                "v1",
                WorkerArch::Amd64,
                crate::services::versioning::WorkerOs::Linux,
                &domains
            )
            .is_err(),
            "invalid repo"
        );
        assert!(
            crate::services::versioning::build_release_urls(
                "https://evil.example.com/dist",
                "v1",
                WorkerArch::Amd64,
                crate::services::versioning::WorkerOs::Linux,
                &domains
            )
            .is_err(),
            "host not in allowlist"
        );
        assert!(
            crate::services::versioning::build_release_urls(
                "example/huginn",
                "v1",
                WorkerArch::Amd64,
                crate::services::versioning::WorkerOs::Linux,
                &[]
            )
            .is_err(),
            "empty allowlist rejects everything"
        );
    }

    #[tokio::test]
    async fn heartbeat_recovery_loses_to_a_concurrent_revocation() {
        use axum::http::StatusCode;
        use tower::ServiceExt;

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
                notify_vm_recovered: true,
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
        let app = crate::routes::worker::router(state.clone());

        let secret = "s3cret";
        let mut new = crate::models::vm::VmNew::new("worker-1", WorkerArch::Amd64);
        new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, new).await.expect("vm");
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");
        crate::models::vm::set_state(&pool, vm.id, VMState::Offline)
            .await
            .expect("offline")
            .expect("vm exists");

        // Hold the VM row so the heartbeat blocks after authenticating with
        // the still-offline row. Then revoke before releasing the lock.
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query("SELECT id FROM vms WHERE id = $1 FOR UPDATE")
            .bind(vm.id)
            .execute(&mut *tx)
            .await
            .expect("lock vm");

        let mut request = crate::routes::worker::testing::json_request(
            "POST",
            "/api/worker/heartbeat",
            serde_json::json!({}),
        );
        request
            .headers_mut()
            .insert("x-worker-id", vm.id.to_string().parse().unwrap());
        request
            .headers_mut()
            .insert("x-worker-secret", secret.parse().unwrap());
        let handle = tokio::spawn(async move { app.oneshot(request).await.unwrap() });

        // Wait until the heartbeat connection is blocked on the row lock.
        let mut blocked = false;
        for _ in 0..500 {
            let count: (i64,) = sqlx::query_as(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .expect("pg_stat_activity");
            if count.0 > 0 {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(blocked, "heartbeat must block on the locked VM row");

        sqlx::query("UPDATE vms SET state = 'revoked'::vm_state WHERE id = $1")
            .bind(vm.id)
            .execute(&mut *tx)
            .await
            .expect("revoke");
        tx.commit().await.expect("commit");

        let response = handle.await.expect("heartbeat task");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = crate::routes::worker::testing::body_json(response).await;
        assert_eq!(body["detail"], "worker not approved");
        let after = crate::models::vm::get_by_id(&pool, vm.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.state, VMState::Revoked);
        assert!(
            server.requests().is_empty(),
            "a revoked VM must not emit a recovery notification"
        );
    }

    #[tokio::test]
    async fn concurrent_heartbeats_both_recover_an_offline_vm_once() {
        use axum::http::StatusCode;
        use tower::ServiceExt;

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
                notify_vm_recovered: true,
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
        let app = crate::routes::worker::router(state.clone());

        let secret = "s3cret";
        let mut new = crate::models::vm::VmNew::new("worker-1", WorkerArch::Amd64);
        new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, new).await.expect("vm");
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");
        crate::models::vm::set_state(&pool, vm.id, VMState::Offline)
            .await
            .expect("offline")
            .expect("vm exists");

        let make_request = |vm_id: uuid::Uuid, secret: &str| {
            let mut request = crate::routes::worker::testing::json_request(
                "POST",
                "/api/worker/heartbeat",
                serde_json::json!({}),
            );
            request
                .headers_mut()
                .insert("x-worker-id", vm_id.to_string().parse().unwrap());
            request
                .headers_mut()
                .insert("x-worker-secret", secret.parse().unwrap());
            request
        };
        let request1 = make_request(vm.id, secret);
        let request2 = make_request(vm.id, secret);

        // Hold the VM row so both heartbeats authenticate with the still-offline
        // row and block on the recovery UPDATE.
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query("SELECT id FROM vms WHERE id = $1 FOR UPDATE")
            .bind(vm.id)
            .execute(&mut *tx)
            .await
            .expect("lock vm");

        let app1 = app.clone();
        let app2 = app;
        let handle1 = tokio::spawn(async move { app1.oneshot(request1).await.unwrap() });
        let handle2 = tokio::spawn(async move { app2.oneshot(request2).await.unwrap() });

        let mut blocked = false;
        for _ in 0..500 {
            let count: (i64,) = sqlx::query_as(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .expect("pg_stat_activity");
            if count.0 >= 2 {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(blocked, "both heartbeats must block on the locked VM row");

        tx.commit().await.expect("commit");

        let response1 = handle1.await.expect("heartbeat task 1");
        let response2 = handle2.await.expect("heartbeat task 2");
        assert_eq!(response1.status(), StatusCode::OK);
        assert_eq!(response2.status(), StatusCode::OK);
        let after = crate::models::vm::get_by_id(&pool, vm.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.state, VMState::Active);
        let requests = server.requests();
        assert_eq!(
            requests.len(),
            1,
            "only the transition winner emits the recovery notification"
        );
    }

    /// N9: an authenticated chunked body over `max_body_bytes` is refused 413
    /// once the byte cap is crossed, without reading the rest of the stream.
    #[tokio::test]
    async fn heartbeat_rejects_oversized_chunked_bodies() {
        use axum::http::StatusCode;
        use tower::ServiceExt;

        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        let (mut request, bytes_read) = crate::routes::worker::testing::chunked_request(
            "POST",
            "/api/worker/heartbeat",
            40,
            2048,
        );
        request
            .headers_mut()
            .insert("x-worker-id", fx.vm.id.to_string().parse().unwrap());
        request
            .headers_mut()
            .insert("x-worker-secret", fx.secret.parse().unwrap());
        let response = fx.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            bytes_read.load(std::sync::atomic::Ordering::SeqCst) < 40 * 2048,
            "the handler must stop reading once max_body_bytes is crossed"
        );
    }

    #[tokio::test]
    async fn heartbeat_rejects_oversized_os_info_and_accepts_a_current_worker() {
        use axum::http::StatusCode;
        use tower::ServiceExt;

        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        let make_request = |body: serde_json::Value| {
            let mut request =
                crate::routes::worker::testing::json_request("POST", "/api/worker/heartbeat", body);
            request
                .headers_mut()
                .insert("x-worker-id", fx.vm.id.to_string().parse().unwrap());
            request
                .headers_mut()
                .insert("x-worker-secret", fx.secret.parse().unwrap());
            request
        };

        let oversized = fx
            .app
            .clone()
            .oneshot(make_request(serde_json::json!({
                "os_info": {"nested": ["x".repeat(5000)]}
            })))
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let current = fx
            .app
            .clone()
            .oneshot(make_request(serde_json::json!({
                "worker_version": "v2.0.0",
                "browser_engine_version": "v0.2.4",
                "os_info": {
                    "os": "linux",
                    "arch": "amd64",
                    "system": "Ubuntu 24.04.2 LTS"
                }
            })))
            .await
            .unwrap();
        assert_eq!(
            current.status(),
            StatusCode::OK,
            "a heartbeat from the current worker format must still succeed"
        );
        let after = crate::models::vm::get_by_id(&fx.pool, fx.vm.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.worker_version.as_deref(), Some("v2.0.0"));
        assert_eq!(after.browser_engine_version.as_deref(), Some("v0.2.4"));
        assert_eq!(after.os_info["system"], "Ubuntu 24.04.2 LTS");
    }

    /// N25: a revocation that wins while an ACTIVE VM heartbeat is in flight
    /// must not be overwritten by the heartbeat writes.
    #[tokio::test]
    async fn heartbeat_does_not_modify_a_revoked_vm() {
        use axum::http::StatusCode;
        use tower::ServiceExt;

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
        let app = crate::routes::worker::router(state.clone());
        let secret = "s3cret";
        let mut new = crate::models::vm::VmNew::new("worker-active", WorkerArch::Amd64);
        new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, new).await.expect("vm");
        let vm = crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");

        let mut tx = pool.begin().await.expect("tx");
        sqlx::query("SELECT id FROM vms WHERE id = $1 FOR UPDATE")
            .bind(vm.id)
            .execute(&mut *tx)
            .await
            .expect("lock vm");

        let mut request = crate::routes::worker::testing::json_request(
            "POST",
            "/api/worker/heartbeat",
            serde_json::json!({
                "worker_version": "v9.9.9",
                "ip_address": "10.0.0.2",
                "browser_engine_version": "v0.2.4",
                "os_info": {"os": "linux"}
            }),
        );
        request
            .headers_mut()
            .insert("x-worker-id", vm.id.to_string().parse().unwrap());
        request
            .headers_mut()
            .insert("x-worker-secret", secret.parse().unwrap());
        let handle = tokio::spawn(async move { app.oneshot(request).await.unwrap() });

        let mut blocked = false;
        for _ in 0..500 {
            let count: (i64,) = sqlx::query_as(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .expect("pg_stat_activity");
            if count.0 > 0 {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(blocked, "heartbeat must block on the locked VM row");

        sqlx::query("UPDATE vms SET state = 'revoked'::vm_state WHERE id = $1")
            .bind(vm.id)
            .execute(&mut *tx)
            .await
            .expect("revoke");
        tx.commit().await.expect("commit");

        let response = handle.await.expect("heartbeat task");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let after = crate::models::vm::get_by_id(&pool, vm.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.state, VMState::Revoked);
        assert_eq!(after.worker_version, None);
        assert_eq!(after.browser_engine_version, None);
        assert_eq!(after.os_info, serde_json::json!({}));
        assert!(after.last_heartbeat_at.is_none());
    }

    // ---- auto-update -------------------------------------------------------

    struct AutoUpdateFixture {
        pool: sqlx::PgPool,
        app: axum::Router,
        vm: crate::models::vm::VM,
        secret: &'static str,
    }

    async fn setup_auto_update_fixture(
        target: &str,
    ) -> Option<(tokio::sync::MutexGuard<'static, ()>, AutoUpdateFixture)> {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return None;
        };
        let guard = crate::db::LIVE_DB_GUARD.lock().await;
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

        crate::models::setting::upsert(
            &pool,
            crate::models::setting::SettingValues {
                target_worker_version: target.to_owned(),
                target_release_repo: "example/huginn".into(),
                allowed_release_domains: serde_json::json!(["github.com"]),
                auto_update_enabled: true,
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
        let app = crate::routes::worker::router(state.clone());

        let secret = "s3cret";
        let mut new = crate::models::vm::VmNew::new("worker-auto", WorkerArch::Amd64);
        new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, new).await.expect("vm");
        let vm = crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");

        Some((
            guard,
            AutoUpdateFixture {
                pool,
                app,
                vm,
                secret,
            },
        ))
    }

    async fn send_heartbeat(
        fixture: &AutoUpdateFixture,
        worker_version: &str,
    ) -> axum::response::Response {
        use tower::ServiceExt;

        let mut request = crate::routes::worker::testing::json_request(
            "POST",
            "/api/worker/heartbeat",
            serde_json::json!({ "worker_version": worker_version }),
        );
        request
            .headers_mut()
            .insert("x-worker-id", fixture.vm.id.to_string().parse().unwrap());
        request
            .headers_mut()
            .insert("x-worker-secret", fixture.secret.parse().unwrap());
        fixture.app.clone().oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn heartbeat_records_valid_max_exec_mode_and_ignores_invalid_or_absent() {
        use axum::http::StatusCode;
        use tower::ServiceExt;

        let Some((_guard, fx)) = setup_auto_update_fixture("v1.0.0").await else {
            return;
        };
        let send = |body: serde_json::Value| {
            let fx = &fx;
            async move {
                let mut request = crate::routes::worker::testing::json_request(
                    "POST",
                    "/api/worker/heartbeat",
                    body,
                );
                request
                    .headers_mut()
                    .insert("x-worker-id", fx.vm.id.to_string().parse().unwrap());
                request
                    .headers_mut()
                    .insert("x-worker-secret", fx.secret.parse().unwrap());
                fx.app.clone().oneshot(request).await.unwrap()
            }
        };
        let stored_mode = || async {
            let (mode,): (Option<String>,) =
                sqlx::query_as("SELECT max_exec_mode::text FROM vms WHERE id = $1")
                    .bind(fx.vm.id)
                    .fetch_one(&fx.pool)
                    .await
                    .expect("read max_exec_mode");
            mode
        };

        let response = send(serde_json::json!({"max_exec_mode": "whitelist"})).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(stored_mode().await.as_deref(), Some("whitelist"));

        let response = send(serde_json::json!({"max_exec_mode": "root"})).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "invalid value is ignored"
        );
        assert_eq!(
            stored_mode().await.as_deref(),
            Some("whitelist"),
            "an invalid value must not overwrite the stored limit"
        );

        let response = send(serde_json::json!({"max_exec_mode": "custom"})).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(stored_mode().await.as_deref(), Some("custom"));

        let response = send(serde_json::json!({"worker_version": "v1.0.0"})).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            stored_mode().await.as_deref(),
            Some("custom"),
            "an absent field must preserve the stored limit"
        );
    }

    async fn pending_update_count(pool: &sqlx::PgPool, vm_id: uuid::Uuid) -> i64 {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM tasks \
             WHERE vm_id = $1 AND type = 'update'::task_type \
               AND status = 'pending'::task_status",
        )
        .bind(vm_id)
        .fetch_one(pool)
        .await
        .expect("count tasks");
        count
    }

    async fn insert_auto_update_task(
        pool: &sqlx::PgPool,
        vm_id: uuid::Uuid,
        target: &str,
        status: crate::models::enums::TaskStatus,
        finished_at: chrono::DateTime<Utc>,
    ) {
        sqlx::query(
            "INSERT INTO tasks (id, vm_id, type, action_name, payload, status, retries, \
             created_by, finished_at, created_at, updated_at) \
             VALUES ($1, $2, 'update'::task_type, 'update_worker', $3, $4, 0, \
             'auto-update', $5, $5, $5)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(vm_id)
        .bind(serde_json::json!({ "target_version": target }))
        .bind(status)
        .bind(finished_at)
        .execute(pool)
        .await
        .expect("insert update task");
    }

    #[tokio::test]
    async fn auto_update_older_target_queues_nothing() {
        use axum::http::StatusCode;

        let Some((_guard, fx)) = setup_auto_update_fixture("v1.0.0").await else {
            return;
        };
        let response = send_heartbeat(&fx, "v2.0.0").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            pending_update_count(&fx.pool, fx.vm.id).await,
            0,
            "an older target must not create an automatic update task"
        );
    }

    #[tokio::test]
    async fn auto_update_newer_target_queues_one_task() {
        use axum::http::StatusCode;

        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        let response = send_heartbeat(&fx, "v1.0.0").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(pending_update_count(&fx.pool, fx.vm.id).await, 1);
    }

    #[tokio::test]
    async fn auto_update_recent_failure_for_same_target_is_not_retried() {
        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        insert_auto_update_task(
            &fx.pool,
            fx.vm.id,
            "v2.0.0",
            crate::models::enums::TaskStatus::Failed,
            Utc::now(),
        )
        .await;
        send_heartbeat(&fx, "v1.0.0").await;
        assert_eq!(
            pending_update_count(&fx.pool, fx.vm.id).await,
            0,
            "a recent failed auto-update toward the same target must back off"
        );
    }

    #[tokio::test]
    async fn auto_update_recent_timeout_for_same_target_is_not_retried() {
        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        insert_auto_update_task(
            &fx.pool,
            fx.vm.id,
            "v2.0.0",
            crate::models::enums::TaskStatus::Timeout,
            Utc::now(),
        )
        .await;
        send_heartbeat(&fx, "v1.0.0").await;
        assert_eq!(
            pending_update_count(&fx.pool, fx.vm.id).await,
            0,
            "a recent timed-out auto-update toward the same target must back off"
        );
    }

    #[tokio::test]
    async fn auto_update_old_failure_for_same_target_is_retried() {
        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        insert_auto_update_task(
            &fx.pool,
            fx.vm.id,
            "v2.0.0",
            crate::models::enums::TaskStatus::Failed,
            Utc::now() - chrono::Duration::hours(7),
        )
        .await;
        send_heartbeat(&fx, "v1.0.0").await;
        assert_eq!(pending_update_count(&fx.pool, fx.vm.id).await, 1);
    }

    #[tokio::test]
    async fn auto_update_recent_failure_for_new_target_is_tried_immediately() {
        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        insert_auto_update_task(
            &fx.pool,
            fx.vm.id,
            "v1.5.0",
            crate::models::enums::TaskStatus::Failed,
            Utc::now(),
        )
        .await;
        send_heartbeat(&fx, "v1.0.0").await;
        assert_eq!(pending_update_count(&fx.pool, fx.vm.id).await, 1);
    }

    #[tokio::test]
    async fn auto_update_unreadable_version_keeps_current_behavior() {
        for (target, worker_version) in [("nightly", "v1.0.0"), ("v1.0.0", "nightly")] {
            let Some((guard, fx)) = setup_auto_update_fixture(target).await else {
                return;
            };
            send_heartbeat(&fx, worker_version).await;
            assert_eq!(
                pending_update_count(&fx.pool, fx.vm.id).await,
                1,
                "unreadable versions must keep the previous auto-update behavior"
            );
            drop(guard);
        }
    }

    #[tokio::test]
    async fn auto_update_manual_update_after_failure_is_accepted() {
        let Some((_guard, fx)) = setup_auto_update_fixture("v2.0.0").await else {
            return;
        };
        insert_auto_update_task(
            &fx.pool,
            fx.vm.id,
            "v2.0.0",
            crate::models::enums::TaskStatus::Failed,
            Utc::now(),
        )
        .await;
        let fleet = crate::routes::fleet::FleetState::new(
            fx.pool.clone(),
            crate::config::Config {
                require_tls: false,
                ..crate::config::Config::default()
            },
        );
        let task = crate::routes::fleet::tasks::create_update_task(
            &fleet,
            &fx.vm,
            "v2.0.0",
            "example/huginn",
            &["github.com".to_owned()],
            "manual-user",
        )
        .await
        .expect("manual update must not be blocked by the auto-update backoff");
        assert_eq!(task.task_type, crate::models::enums::TaskType::Update);
        assert_eq!(pending_update_count(&fx.pool, fx.vm.id).await, 1);
    }
}
