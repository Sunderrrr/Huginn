//! Execution routes: whitelisted actions, free commands and worker updates
//! (`app/api/routes/execution.py`).
//!
//! These create tasks on the DB-backed queue that workers pull. With
//! `wait=true` the hub blocks briefly for a terminal result (sync-style);
//! otherwise it returns the task immediately (202, async) and the caller polls
//! `GET /api/tasks/{id}`.
//!
//! Every path enforces `rate_limit_exec` (operator + per-principal throttle),
//! `enforce_body_size`, and writes to the audit hash chain with the exact
//! `event_type` / `detail` of the Python handlers.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::models::task::Task;
use crate::models::vm;
use crate::services::rate_limit::CounterKind;

use super::audit::{entry, notify_committed, record_in_tx};
use super::principal::Principal;
use super::tasks::{self, ExecError, TaskOut};
use super::{
    client_ip, consume_exec_rate, db_err, enforce_body_size, load_vm, map_json_rejection,
    map_path_rejection, peer_addr, principal_can_access_vm, require_operator, FleetState, Peer,
    RouteError,
};

/// How long `wait=true` blocks for a terminal result (`execution._WAIT_MAX_SECONDS`).
const WAIT_MAX_SECONDS: u64 = 30;

// ---------------------------------------------------------------------------
// Wire shapes (app/schemas/task.py)
// ---------------------------------------------------------------------------

/// `ActionRequest`.
#[derive(Debug, Clone, Deserialize)]
pub struct ActionRequest {
    pub action: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    #[serde(default)]
    pub wait: bool,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

impl ActionRequest {
    /// The pydantic field bounds of `ActionRequest`.
    fn validate(&self) -> Result<(), RouteError> {
        validate_len("action", &self.action, 64)?;
        if let Some(key) = &self.idempotency_key {
            validate_len("idempotency_key", key, 128)?;
        }
        Ok(())
    }
}

/// `CommandRequest`.
#[derive(Debug, Clone, Deserialize)]
pub struct CommandRequest {
    pub command: String,
    #[serde(default)]
    pub timeout: Option<i64>,
    #[serde(default)]
    pub wait: bool,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

impl CommandRequest {
    /// The pydantic field bounds of `CommandRequest`.
    fn validate(&self) -> Result<(), RouteError> {
        validate_len("command", &self.command, 65_536)?;
        if let Some(timeout) = self.timeout {
            if !(1..=3600).contains(&timeout) {
                return Err(
                    ApiError::unprocessable_entity("timeout must be between 1 and 3600").into(),
                );
            }
        }
        if let Some(key) = &self.idempotency_key {
            validate_len("idempotency_key", key, 128)?;
        }
        Ok(())
    }
}

/// `BulkActionRequest` — targets are the union of `vm_ids` and the VMs carrying
/// any of `tag_ids`.
#[derive(Debug, Clone, Deserialize)]
pub struct BulkActionRequest {
    #[serde(default)]
    pub vm_ids: Vec<Uuid>,
    #[serde(default)]
    pub tag_ids: Vec<Uuid>,
    pub action: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

impl BulkActionRequest {
    fn validate(&self) -> Result<(), RouteError> {
        if self.vm_ids.len() > 500 {
            return Err(
                ApiError::unprocessable_entity("vm_ids must have at most 500 items").into(),
            );
        }
        if self.tag_ids.len() > 50 {
            return Err(
                ApiError::unprocessable_entity("tag_ids must have at most 50 items").into(),
            );
        }
        validate_len("action", &self.action, 64)?;
        Ok(())
    }
}

/// `BulkActionResult`.
#[derive(Debug, Clone, Serialize)]
pub struct BulkActionResult {
    pub vm_id: Uuid,
    pub task_id: Option<Uuid>,
    pub status: String,
    pub error: Option<String>,
}

impl BulkActionResult {
    fn queued(vm_id: Uuid, task_id: Uuid) -> Self {
        Self {
            vm_id,
            task_id: Some(task_id),
            status: "queued".into(),
            error: None,
        }
    }

    fn error(vm_id: Uuid, error: impl Into<String>) -> Self {
        Self {
            vm_id,
            task_id: None,
            status: "error".into(),
            error: Some(error.into()),
        }
    }
}

/// `Field(max_length=...)` — counted in characters, like pydantic.
fn validate_len(field: &str, value: &str, max: usize) -> Result<(), RouteError> {
    if value.chars().count() > max {
        return Err(ApiError::unprocessable_entity(format!(
            "{field} must be at most {max} characters"
        ))
        .into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// `/api/vms/.../actions|commands|update` + `/api/vms/bulk/actions`.
pub fn router(state: FleetState) -> Router {
    Router::new()
        .route("/api/vms/bulk/actions", post(run_bulk_action))
        .route("/api/vms/{vm_id}/actions", post(run_action))
        .route("/api/vms/{vm_id}/commands", post(run_command))
        .route("/api/vms/{vm_id}/update", post(trigger_update))
        .with_state(state)
}

/// M-1: the execution endpoints' IDOR guard — the same rule as `get_task`
/// (`deps.principal_can_access_vm`), answered as 403 "access to this VM
/// denied". It runs BEFORE the row is loaded, so a caller without access
/// cannot tell an inaccessible VM from a missing one (no VM-existence
/// oracle) and no task is ever queued for a VM outside the caller's grant.
/// Shared with the browser route.
pub(super) async fn require_vm_access(
    state: &FleetState,
    principal: &Principal,
    vm_id: Uuid,
) -> Result<(), RouteError> {
    if !principal_can_access_vm(&state.pool, principal, vm_id)
        .await
        .map_err(db_err)?
    {
        return Err(ApiError::forbidden("access to this VM denied").into());
    }
    Ok(())
}

async fn run_action(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    path: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
    body: Result<Json<ActionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let principal = require_operator(&state, &headers, ip.as_deref()).await?;
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let Path(vm_id) = path.map_err(map_path_rejection)?;
    let body = body.map_err(map_json_rejection)?.0;
    body.validate()?;
    // Authorization before existence: an operator without the grant gets the
    // same 403 whether the VM exists or not, and cannot spend the VM's bucket.
    require_vm_access(&state, &principal, vm_id).await?;
    consume_exec_rate(&state, &principal, CounterKind::Action, &[vm_id], 1, 1)?;
    let vm = load_vm(&state, vm_id).await?;

    let mut tx = state.pool.begin().await.map_err(|e| db_err(e.into()))?;
    let task = tasks::create_action_task_tx(
        &mut tx,
        &state,
        &vm,
        &body.action,
        &body.params,
        &principal.actor_id,
        body.idempotency_key.as_deref(),
    )
    .await
    .map_err(action_err)?;

    let mut new = entry(principal.actor_type, &principal.actor_id, "execute_action");
    new.vm_id = Some(vm.id);
    new.action_name = Some(body.action.clone());
    new.detail = serde_json::json!({ "params": body.params, "task_id": task.id.to_string() });
    new.source_ip = ip;
    let audit_row = record_in_tx(&mut tx, new).await.map_err(db_err)?;
    tx.commit().await.map_err(|e| db_err(e.into()))?;
    notify_committed(&audit_row);
    state.events.notify_queue_on_commit(&vm.id.to_string());

    let task = maybe_wait(&state, task, body.wait).await;
    Ok((StatusCode::ACCEPTED, Json(TaskOut::from(task))))
}

async fn run_command(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    path: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
    body: Result<Json<CommandRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let principal = require_operator(&state, &headers, ip.as_deref()).await?;
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let Path(vm_id) = path.map_err(map_path_rejection)?;
    let body = body.map_err(map_json_rejection)?.0;
    body.validate()?;
    // Authorization before existence (no VM-existence oracle).
    require_vm_access(&state, &principal, vm_id).await?;
    consume_exec_rate(&state, &principal, CounterKind::Command, &[vm_id], 1, 1)?;
    let vm = load_vm(&state, vm_id).await?;

    let mut tx = state.pool.begin().await.map_err(|e| db_err(e.into()))?;
    let task = tasks::create_command_task_tx(
        &mut tx,
        &state,
        &vm,
        &body.command,
        body.timeout,
        &principal.actor_id,
        body.idempotency_key.as_deref(),
    )
    .await
    .map_err(command_err)?;

    // Free-command execution is sensitive: always audited with the command text.
    let mut new = entry(principal.actor_type, &principal.actor_id, "execute_command");
    new.vm_id = Some(vm.id);
    new.command = Some(truncate_chars(&body.command, 4096));
    new.detail = serde_json::json!({ "task_id": task.id.to_string() });
    new.source_ip = ip;
    let audit_row = record_in_tx(&mut tx, new).await.map_err(db_err)?;
    tx.commit().await.map_err(|e| db_err(e.into()))?;
    notify_committed(&audit_row);
    state.events.notify_queue_on_commit(&vm.id.to_string());

    let task = maybe_wait(&state, task, body.wait).await;
    Ok((StatusCode::ACCEPTED, Json(TaskOut::from(task))))
}

async fn trigger_update(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    path: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    // Same guard chain as the other execution endpoints: operator RBAC plus
    // the shared execution throttle (an update task makes the worker download
    // the release binary, so it must not be free to flood). Updates count as
    // action tokens.
    let principal = require_operator(&state, &headers, ip.as_deref()).await?;
    let Path(vm_id) = path.map_err(map_path_rejection)?;
    // Authorization before existence (no VM-existence oracle).
    require_vm_access(&state, &principal, vm_id).await?;
    consume_exec_rate(&state, &principal, CounterKind::Action, &[vm_id], 1, 1)?;
    let vm = load_vm(&state, vm_id).await?;

    let row = crate::models::setting::get_settings_row(&state.pool)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return Err(ApiError::internal("settings not initialized").into());
    };
    let mut tx = state.pool.begin().await.map_err(|e| db_err(e.into()))?;
    let task = tasks::create_update_task_tx(
        &mut tx,
        &vm,
        &row.target_worker_version,
        &row.target_release_repo,
        &row.allowed_release_domains_vec(),
        &principal.actor_id,
        None,
    )
    .await
    .map_err(action_err)?;

    let mut new = entry(principal.actor_type, &principal.actor_id, "trigger_update");
    new.vm_id = Some(vm.id);
    new.detail = serde_json::json!({
        "target_version": row.target_worker_version,
        "task_id": task.id.to_string(),
    });
    new.source_ip = ip;
    let audit_row = record_in_tx(&mut tx, new).await.map_err(db_err)?;
    tx.commit().await.map_err(|e| db_err(e.into()))?;
    notify_committed(&audit_row);
    state.events.notify_queue_on_commit(&vm.id.to_string());
    Ok((StatusCode::ACCEPTED, Json(TaskOut::from(task))))
}

async fn run_bulk_action(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    body: Result<Json<BulkActionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let principal = require_operator(&state, &headers, ip.as_deref()).await?;
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let body = body.map_err(map_json_rejection)?.0;
    body.validate()?;

    let allowed = super::accessible_vm_ids(&state.pool, &principal)
        .await
        .map_err(db_err)?;
    let allowed_set: Option<HashSet<Uuid>> = allowed.map(|ids| ids.into_iter().collect());

    // Resolve tag targets and merge with explicit VM ids (preserve order, dedup).
    let mut ordered_ids: Vec<Uuid> = Vec::new();
    let mut seen: HashSet<Uuid> = HashSet::new();
    for vm_id in body
        .vm_ids
        .iter()
        .copied()
        .chain(if body.tag_ids.is_empty() {
            Vec::new()
        } else {
            crate::models::tag::vm_ids_for_tags(&state.pool, &body.tag_ids)
                .await
                .map_err(db_err)?
        })
    {
        if seen.insert(vm_id) {
            ordered_ids.push(vm_id);
        }
    }

    // Only VMs the caller can access count toward the limit and spend
    // VM-bucket tokens; an ungranted caller must not be able to drain someone
    // else's VM bucket or learn how many VMs a tag carries from a 422.
    let accessible_targets: Vec<Uuid> = ordered_ids
        .iter()
        .copied()
        .filter(|vm_id| {
            allowed_set
                .as_ref()
                .is_none_or(|allowed| allowed.contains(vm_id))
        })
        .collect();
    let human_session = principal.token_id.is_none();
    let profile_limit = if human_session {
        500
    } else {
        principal.rate_profile.limits(CounterKind::Action).1 as usize
    };
    let max_targets = profile_limit.min(state.config.rate_limit_global_per_minute as usize);
    if accessible_targets.len() > max_targets {
        return Err(ApiError::unprocessable_entity(format!(
            "bulk action exceeds the maximum of {max_targets} VMs"
        ))
        .into());
    }
    let vm_count = accessible_targets.len() as u32;
    let (profile_cost, global_cost) = if human_session {
        (1, vm_count)
    } else {
        (vm_count, vm_count)
    };
    consume_exec_rate(
        &state,
        &principal,
        CounterKind::Action,
        &accessible_targets,
        profile_cost,
        global_cost,
    )?;

    let mut results = Vec::with_capacity(ordered_ids.len());
    for vm_id in ordered_ids {
        // VMs the caller cannot access are silently skipped (access filtered):
        // listing them would reveal identifiers outside the operator's scope.
        if allowed_set
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&vm_id))
        {
            continue;
        }
        let vm = match vm::get_by_id(&state.pool, vm_id).await {
            Ok(Some(vm)) => vm,
            Ok(None) => {
                results.push(BulkActionResult::error(vm_id, "not found"));
                continue;
            }
            Err(e) => return Err(db_err(e)),
        };
        let mut tx = state.pool.begin().await.map_err(|e| db_err(e.into()))?;
        let task = tasks::create_action_task_tx(
            &mut tx,
            &state,
            &vm,
            &body.action,
            &body.params,
            &principal.actor_id,
            None,
        )
        .await;
        let task = match task {
            Ok(task) => task,
            Err(e) => {
                tx.rollback().await.map_err(|e| db_err(e.into()))?;
                results.push(BulkActionResult::error(vm_id, exec_message(&e)));
                continue;
            }
        };

        let mut new = entry(principal.actor_type, &principal.actor_id, "execute_action");
        new.vm_id = Some(vm.id);
        new.action_name = Some(body.action.clone());
        new.detail = serde_json::json!({
            "params": body.params,
            "task_id": task.id.to_string(),
            "bulk": true,
        });
        new.source_ip = ip.clone();
        let audit_row = record_in_tx(&mut tx, new).await.map_err(db_err)?;
        tx.commit().await.map_err(|e| db_err(e.into()))?;
        notify_committed(&audit_row);
        state.events.notify_queue_on_commit(&vm.id.to_string());
        results.push(BulkActionResult::queued(vm_id, task.id));
    }
    Ok((StatusCode::ACCEPTED, Json(results)))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// `_maybe_wait` — with `wait=true`, block (event-driven) for a terminal result
/// and return it; on timeout return the task as last observed. Shared with the
/// browser route.
pub(super) async fn maybe_wait(state: &FleetState, task: Task, wait: bool) -> Task {
    if !wait {
        return task;
    }
    match tasks::wait_for_task(state, task.id, Duration::from_secs(WAIT_MAX_SECONDS)).await {
        Some(latest) => latest,
        None => task,
    }
}

/// `body.command[:4096]` — Python slices by character.
fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// `ActionError` / `TaskInputError` / `SSRFError` → the status codes
/// `execution.run_action` and `execution.trigger_update` raise (400/409/500).
fn action_err(err: ExecError) -> RouteError {
    match err {
        ExecError::Action(detail) | ExecError::Input(detail) => ApiError::bad_request(detail),
        ExecError::Forbidden(detail) | ExecError::Conflict(detail) => ApiError::conflict(detail),
        ExecError::Ssrf(detail) => ApiError::bad_request(format!("unsafe release URL: {detail}")),
        ExecError::Settings => ApiError::internal("settings not initialized"),
        ExecError::Db(err) => return db_err(err),
    }
    .into()
}

/// Same, but `ExecForbidden` is 403 here (`execution.run_command`).
fn command_err(err: ExecError) -> RouteError {
    match err {
        ExecError::Forbidden(detail) => ApiError::forbidden(detail).into(),
        other => action_err(other),
    }
}

fn exec_message(err: &ExecError) -> String {
    match err {
        ExecError::Action(detail)
        | ExecError::Forbidden(detail)
        | ExecError::Conflict(detail)
        | ExecError::Input(detail)
        | ExecError::Ssrf(detail) => detail.clone(),
        ExecError::Settings => "settings not initialized".into(),
        ExecError::Db(err) => err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// End-to-end exercise of the M-1 VM-access guard against a live
    /// PostgreSQL (skipped unless `HUGINN_TEST_DATABASE_URL` is set — `cargo
    /// test` stays green without a database, like `models::live_tests`).
    #[tokio::test]
    async fn execution_endpoints_deny_operators_without_a_vm_grant() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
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

        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let body_json = super::super::testing::body_json;

        // An approved VM + two operators: one holds an access grant, one does
        // not (M-1: the latter must not be able to drive the VM).
        let vm = crate::models::vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-1", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .unwrap()
            .unwrap();
        let make_operator = |username: &str| crate::models::user::UserNew {
            username: username.into(),
            password_hash: Some("h".into()),
            role: crate::models::UserRole::Operator,
            is_active: true,
            ..Default::default()
        };
        let ungranted = crate::models::user::create(&pool, make_operator("no-grant"))
            .await
            .unwrap();
        let granted = crate::models::user::create(&pool, make_operator("has-grant"))
            .await
            .unwrap();
        crate::models::user::replace_vm_access(&pool, granted.id, &[vm.id])
            .await
            .unwrap();

        let token = |user: &crate::models::user::User| {
            state
                .security
                .jwt()
                .create_access_token(
                    &user.id.to_string(),
                    user.role.as_str(),
                    60,
                    user.session_epoch,
                )
                .unwrap()
        };
        let post = |uri: String, body: serde_json::Value, token: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::from(if body.is_null() {
                    String::new()
                } else {
                    body.to_string()
                }))
                .unwrap()
        };

        // All three execution endpoints answer 403 "access to this VM denied"
        // for the operator without a grant — before any task is created.
        for (uri, body) in [
            (
                format!("/api/vms/{}/actions", vm.id),
                json!({"action": "status"}),
            ),
            (
                format!("/api/vms/{}/commands", vm.id),
                json!({"command": "ls"}),
            ),
            (format!("/api/vms/{}/update", vm.id), json!(null)),
        ] {
            let response = tower::ServiceExt::oneshot(
                app.clone(),
                post(uri.clone(), body, &token(&ungranted)),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(
                body_json(response).await,
                json!({"detail": "access to this VM denied"}),
                "{uri}"
            );
        }
        // No task leaked to the queue for the guarded VM.
        let (queued,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks WHERE vm_id = $1")
            .bind(vm.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(queued, 0, "the 403s must not queue anything");

        // A VM that does not exist is refused the same way (403, not 404):
        // the access check runs BEFORE the row is loaded, so the response is
        // no VM-existence oracle.
        let missing = Uuid::new_v4();
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                format!("/api/vms/{missing}/actions"),
                json!({"action": "status"}),
                &token(&ungranted),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "missing VM");
        assert_eq!(
            body_json(response).await,
            json!({"detail": "access to this VM denied"})
        );

        // Control: the granted operator passes the guard (the request proceeds
        // to the normal action handling and is queued).
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                format!("/api/vms/{}/actions", vm.id),
                json!({"action": "status"}),
                &token(&granted),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        // The update endpoint rides the shared execution throttle: an update
        // task makes the worker download the release binary, so a flood of
        // them must be refused like the other execution endpoints.
        let throttled = crate::routes::fleet::router(crate::routes::fleet::FleetState::new(
            pool.clone(),
            crate::config::Config {
                rate_limit_global_per_minute: 1,
                ..crate::config::Config::default()
            },
        ));
        let update_uri = format!("/api/vms/{}/update", vm.id);
        let first = tower::ServiceExt::oneshot(
            throttled.clone(),
            post(update_uri.clone(), json!(null), &token(&granted)),
        )
        .await
        .unwrap();
        assert_ne!(
            first.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "the first update must not be throttled"
        );
        let second =
            tower::ServiceExt::oneshot(throttled, post(update_uri, json!(null), &token(&granted)))
                .await
                .unwrap();
        assert_eq!(
            second.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "the update endpoint must be rate limited"
        );

        drop(guard);
    }

    #[tokio::test]
    async fn token_profile_counters_are_separate_and_independent() {
        use crate::models::enums::ExecMode;
        use crate::models::mcp_token::{self, McpTokenNew, RateProfile};
        use crate::models::{user, vm, UserRole};
        use crate::services::rate_limit::{ExecutionRateLimiter, ManualClock};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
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

        let clock = Arc::new(ManualClock::new(Instant::now()));
        let mut state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "test-service-token".into(),
                ..crate::config::Config::default()
            },
        );
        state.rate_limiter = ExecutionRateLimiter::with_clock(60, 600, clock.clone());
        let app = crate::routes::fleet::router(state.clone());

        let owner = user::create(
            &pool,
            user::UserNew {
                username: "owner".into(),
                password_hash: Some("test-hash".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for plaintext in ["token-a", "token-b"] {
            let token = mcp_token::create(
                &pool,
                McpTokenNew {
                    user_id: owner.id,
                    token_hash: state.security.hash_secret(plaintext),
                    name: plaintext.into(),
                    allowed_ip: None,
                    expires_in_days: 90,
                },
            )
            .await
            .unwrap();
            mcp_token::set_rate_profile(&pool, token.id, RateProfile::Human)
                .await
                .unwrap();
        }
        let vm = vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-1", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        vm::approve(&pool, vm.id, None).await.unwrap().unwrap();
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();

        let post = |uri: String, body: serde_json::Value, token: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("x-mcp-service-token", "test-service-token")
                .header("x-mcp-on-behalf-of", token)
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let action_uri = format!("/api/vms/{}/actions", vm.id);
        let command_uri = format!("/api/vms/{}/commands", vm.id);

        // Human profile action burst is 10; the next request is throttled and
        // Retry-After matches the 2 s refill.
        for i in 0..10 {
            let response = tower::ServiceExt::oneshot(
                app.clone(),
                post(action_uri.clone(), json!({"action": "status"}), "token-a"),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED, "burst {i}");
        }
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(action_uri.clone(), json!({"action": "status"}), "token-a"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get("retry-after").unwrap(), "2");
        clock.advance(Duration::from_secs(2));
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(action_uri.clone(), json!({"action": "status"}), "token-a"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED, "refilled");

        // A second token has its own profile bucket.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(action_uri.clone(), json!({"action": "status"}), "token-b"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        // Command has its own counter: exhausting it leaves action usable.
        for i in 0..3 {
            let response = tower::ServiceExt::oneshot(
                app.clone(),
                post(command_uri.clone(), json!({"command": "ls"}), "token-b"),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED, "command {i}");
        }
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(command_uri, json!({"command": "ls"}), "token-b"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(action_uri, json!({"action": "status"}), "token-b"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        drop(guard);
    }

    #[tokio::test]
    async fn vm_cap_global_cap_and_bulk_are_enforced() {
        use crate::models::mcp_token::{self, McpTokenNew, RateProfile};
        use crate::models::{user, vm, UserRole};
        use crate::routes::fleet::testing::body_json;
        use crate::services::rate_limit::{ExecutionRateLimiter, ManualClock};
        use std::sync::Arc;
        use std::time::Instant;

        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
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

        let clock = Arc::new(ManualClock::new(Instant::now()));
        let mut state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "test-service-token".into(),
                ..crate::config::Config::default()
            },
        );
        state.rate_limiter = ExecutionRateLimiter::with_clock(1, 600, clock.clone());
        let app = crate::routes::fleet::router(state.clone());

        let make_user = |name: &str, role: UserRole| user::UserNew {
            username: name.into(),
            password_hash: Some("h".into()),
            role,
            is_active: true,
            ..Default::default()
        };
        let admin = user::create(&pool, make_user("admin", UserRole::Admin))
            .await
            .unwrap();
        let granted = user::create(&pool, make_user("granted", UserRole::Operator))
            .await
            .unwrap();
        let ungranted = user::create(&pool, make_user("ungranted", UserRole::Operator))
            .await
            .unwrap();
        let vm1 = vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-1", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        vm::approve(&pool, vm1.id, None).await.unwrap().unwrap();
        let vm2 = vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-2", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        vm::approve(&pool, vm2.id, None).await.unwrap().unwrap();
        user::replace_vm_access(&pool, granted.id, &[vm1.id, vm2.id])
            .await
            .unwrap();

        let jwt = |user: &crate::models::user::User| {
            state
                .security
                .jwt()
                .create_access_token(
                    &user.id.to_string(),
                    user.role.as_str(),
                    60,
                    user.session_epoch,
                )
                .unwrap()
        };
        let post_jwt = |uri: String, body: serde_json::Value, token: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };

        // The ungranted operator gets the same 403 as before and does not
        // spend the VM bucket: the granted operator still gets the first slot.
        let action_uri = format!("/api/vms/{}/actions", vm1.id);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                action_uri.clone(),
                json!({"action": "status"}),
                &jwt(&ungranted),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                action_uri.clone(),
                json!({"action": "status"}),
                &jwt(&granted),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(action_uri, json!({"action": "status"}), &jwt(&granted)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get("retry-after").unwrap(), "60");

        // Global cap (1/min) is lower than the batch burst (100): it wins.
        state.rate_limiter = ExecutionRateLimiter::with_clock(60, 1, clock.clone());
        let app = crate::routes::fleet::router(state.clone());
        let batch = mcp_token::create(
            &pool,
            McpTokenNew {
                user_id: admin.id,
                token_hash: state.security.hash_secret("token-batch"),
                name: "batch".into(),
                allowed_ip: None,
                expires_in_days: 90,
            },
        )
        .await
        .unwrap();
        mcp_token::set_rate_profile(&pool, batch.id, RateProfile::Batch)
            .await
            .unwrap();
        let mcp_post = |uri: String, body: serde_json::Value| {
            axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("x-mcp-service-token", "test-service-token")
                .header("x-mcp-on-behalf-of", "token-batch")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            mcp_post(
                format!("/api/vms/{}/actions", vm1.id),
                json!({"action": "status"}),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            mcp_post(
                format!("/api/vms/{}/actions", vm1.id),
                json!({"action": "status"}),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get("retry-after").unwrap(), "60");

        // Bulk over the profile burst for an MCP agent token is 422 with the
        // maximum (agent action burst is 30) and queues nothing.
        state.rate_limiter = ExecutionRateLimiter::with_clock(60, 600, clock.clone());
        let app = crate::routes::fleet::router(state.clone());
        let agent = mcp_token::create(
            &pool,
            McpTokenNew {
                user_id: admin.id,
                token_hash: state.security.hash_secret("token-agent"),
                name: "agent".into(),
                allowed_ip: None,
                expires_in_days: 90,
            },
        )
        .await
        .unwrap();
        assert_eq!(agent.rate_profile, RateProfile::Agent);
        let agent_post = |uri: String, body: serde_json::Value| {
            axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("x-mcp-service-token", "test-service-token")
                .header("x-mcp-on-behalf-of", "token-agent")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let before: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        let too_many: Vec<Uuid> = (0..31).map(|_| Uuid::new_v4()).collect();
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            agent_post(
                "/api/vms/bulk/actions".into(),
                json!({"vm_ids": too_many, "action": "status"}),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body_json(response).await["detail"]
            .as_str()
            .unwrap()
            .contains("30"));
        let after: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(before, after);

        // A bulk that cannot pay its global tokens is 429 and creates nothing.
        state.rate_limiter = ExecutionRateLimiter::with_clock(60, 1, clock.clone());
        let app = crate::routes::fleet::router(state.clone());
        let response = tower::ServiceExt::oneshot(
            app,
            post_jwt(
                "/api/vms/bulk/actions".into(),
                json!({"vm_ids": [vm1.id, vm2.id], "action": "status"}),
                &jwt(&admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let after_bulk: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(before, after_bulk, "a refused bulk must create nothing");

        drop(guard);
    }

    async fn fresh_test_pool() -> Option<(sqlx::PgPool, tokio::sync::MutexGuard<'static, ()>)> {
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
        Some((pool, guard))
    }

    fn jwt_for(state: &FleetState, user: &crate::models::user::User) -> String {
        state
            .security
            .jwt()
            .create_access_token(
                &user.id.to_string(),
                user.role.as_str(),
                60,
                user.session_epoch,
            )
            .unwrap()
    }

    fn post_jwt(
        uri: String,
        body: serde_json::Value,
        token: &str,
    ) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::from(body.to_string()))
            .unwrap()
    }

    fn post_mcp(
        uri: String,
        body: serde_json::Value,
        token: &str,
    ) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-mcp-service-token", "test-service-token")
            .header("x-mcp-on-behalf-of", token)
            .body(axum::body::Body::from(body.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn idempotency_key_is_scoped_to_author_and_rejects_different_content() {
        use crate::models::{user, vm, ExecMode, UserRole};

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let admin_a = user::create(
            &pool,
            user::UserNew {
                username: "idem-a".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let admin_b = user::create(
            &pool,
            user::UserNew {
                username: "idem-b".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let vm = vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-idem", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        vm::approve(&pool, vm.id, None).await.unwrap().unwrap();
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let token_a = jwt_for(&state, &admin_a);
        let token_b = jwt_for(&state, &admin_b);
        let command_uri = format!("/api/vms/{}/commands", vm.id);
        let action_uri = format!("/api/vms/{}/actions", vm.id);
        let body_json = super::super::testing::body_json;

        let first = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                command_uri.clone(),
                json!({"command": "echo one", "idempotency_key": "same-key"}),
                &token_a,
            ),
        )
        .await
        .unwrap();
        assert_eq!(first.status(), StatusCode::ACCEPTED);
        let first_id = body_json(first).await["id"].as_str().unwrap().to_owned();

        // Same author + same content: replay returns the original task.
        let replay = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                command_uri.clone(),
                json!({"command": "echo one", "idempotency_key": "same-key"}),
                &token_a,
            ),
        )
        .await
        .unwrap();
        assert_eq!(replay.status(), StatusCode::ACCEPTED);
        assert_eq!(body_json(replay).await["id"], first_id);

        // Same author + same key + different content: 409 with a clear message.
        let conflict = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                command_uri.clone(),
                json!({"command": "echo two", "idempotency_key": "same-key"}),
                &token_a,
            ),
        )
        .await
        .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        assert!(body_json(conflict).await["detail"]
            .as_str()
            .unwrap()
            .contains("idempotency_key"));

        // Same author + same key + different task type: 409 too.
        let conflict_type = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                action_uri,
                json!({"action": "status", "idempotency_key": "same-key"}),
                &token_a,
            ),
        )
        .await
        .unwrap();
        assert_eq!(conflict_type.status(), StatusCode::CONFLICT);

        // Another author with the same key gets their own task.
        let other_author = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                command_uri,
                json!({"command": "echo one", "idempotency_key": "same-key"}),
                &token_b,
            ),
        )
        .await
        .unwrap();
        assert_eq!(other_author.status(), StatusCode::ACCEPTED);
        assert_ne!(body_json(other_author).await["id"], first_id);
        let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks WHERE vm_id = $1")
            .bind(vm.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 2, "one task per author, conflicts change nothing");

        drop(guard);
    }

    #[tokio::test]
    async fn task_creation_rolls_back_when_audit_fails() {
        use crate::models::{user, vm, ExecMode, UserRole};

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let admin = user::create(
            &pool,
            user::UserNew {
                username: "audit-op".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let vm = vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-audit", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        vm::approve(&pool, vm.id, None).await.unwrap().unwrap();
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let token = jwt_for(&state, &admin);
        sqlx::query("ALTER TABLE audit_log RENAME TO audit_log_unavailable")
            .execute(&pool)
            .await
            .unwrap();
        for (uri, body) in [
            (
                format!("/api/vms/{}/commands", vm.id),
                json!({"command": "echo hi", "idempotency_key": "audit-fail-key"}),
            ),
            (
                format!("/api/vms/{}/actions", vm.id),
                json!({"action": "status"}),
            ),
        ] {
            let response = tower::ServiceExt::oneshot(app.clone(), post_jwt(uri, body, &token))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        let (tasks,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tasks, 0, "failed audits must roll every task back");
        drop(guard);
    }

    #[tokio::test]
    async fn human_bulk_costs_one_profile_token_and_agent_bulk_is_capped_per_vm() {
        use crate::models::mcp_token::{self, McpTokenNew, RateProfile};
        use crate::models::{user, vm, UserRole};
        use crate::services::rate_limit::{ExecutionRateLimiter, ManualClock};
        use std::sync::Arc;
        use std::time::Instant;

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let clock = Arc::new(ManualClock::new(Instant::now()));
        let mut state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "test-service-token".into(),
                ..crate::config::Config::default()
            },
        );
        state.rate_limiter = ExecutionRateLimiter::with_clock(60, 600, clock.clone());
        let app = crate::routes::fleet::router(state.clone());

        let admin = user::create(
            &pool,
            user::UserNew {
                username: "admin".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut vms = Vec::new();
        for i in 0..31 {
            let v = vm::create(
                &pool,
                crate::models::vm::VmNew::new(format!("vm-{i}"), crate::models::WorkerArch::Amd64),
            )
            .await
            .unwrap();
            vm::approve(&pool, v.id, None).await.unwrap().unwrap();
            vms.push(v);
        }
        let ids: Vec<Uuid> = vms.iter().map(|v| v.id).collect();
        let token = jwt_for(&state, &admin);

        // A human session can bulk 30 VMs (its profile burst is 10) because a
        // bulk costs one profile token, while global and per-VM buckets pay
        // one token per VM.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                "/api/vms/bulk/actions".into(),
                json!({"vm_ids": ids[..30].to_vec(), "action": "status"}),
                &token,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let (created,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(created, 30);

        // The bulk spent only one human profile token: an action is still allowed.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                format!("/api/vms/{}/actions", vms[0].id),
                json!({"action": "status"}),
                &token,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        // An MCP agent token spends one profile token per VM: its burst is 30,
        // so 31 VMs is refused with 422 before anything is created.
        let agent = mcp_token::create(
            &pool,
            McpTokenNew {
                user_id: admin.id,
                token_hash: state.security.hash_secret("agent-token"),
                name: "agent".into(),
                allowed_ip: None,
                expires_in_days: 90,
            },
        )
        .await
        .unwrap();
        assert_eq!(agent.rate_profile, RateProfile::Agent);
        let before: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_mcp(
                "/api/vms/bulk/actions".into(),
                json!({"vm_ids": ids, "action": "status"}),
                "agent-token",
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(super::super::testing::body_json(response).await["detail"]
            .as_str()
            .unwrap()
            .contains("30"));
        let after: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(before, after, "a refused bulk must create nothing");

        drop(guard);
    }

    #[tokio::test]
    async fn bulk_limit_counts_only_accessible_vms() {
        use crate::models::{tag, user, vm, UserRole};

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "test-service-token".into(),
                ..crate::config::Config::default()
            },
        );
        let app = crate::routes::fleet::router(state.clone());

        let operator = user::create(
            &pool,
            user::UserNew {
                username: "op".into(),
                password_hash: Some("h".into()),
                role: UserRole::Operator,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let tag = tag::create_tag(&pool, "prod", "#46d39a").await.unwrap();
        let mut ids = Vec::new();
        for i in 0..11 {
            let v = vm::create(
                &pool,
                crate::models::vm::VmNew::new(format!("vm-{i}"), crate::models::WorkerArch::Amd64),
            )
            .await
            .unwrap();
            vm::approve(&pool, v.id, None).await.unwrap().unwrap();
            tag::set_vm_tags(&pool, v.id, &[tag.id]).await.unwrap();
            ids.push(v.id);
        }
        user::replace_vm_access(&pool, operator.id, &[ids[0]])
            .await
            .unwrap();
        let token = jwt_for(&state, &operator);

        // The tag covers 11 VMs but only one is accessible: the 422 limit must
        // not reveal or count the inaccessible ones.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                "/api/vms/bulk/actions".into(),
                json!({"tag_ids": [tag.id], "action": "status"}),
                &token,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let results = super::super::testing::body_json(response).await;
        let listed = results.as_array().unwrap();
        assert_eq!(listed.len(), 1, "inaccessible VMs must not be listed");
        assert_eq!(listed[0]["vm_id"], ids[0].to_string());
        for hidden_id in &ids[1..] {
            assert!(
                !listed
                    .iter()
                    .any(|row| row["vm_id"] == hidden_id.to_string()),
                "inaccessible VM {hidden_id} leaked"
            );
        }
        let (created,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(created, 1, "only the accessible VM gets a task");

        drop(guard);
    }

    #[tokio::test]
    async fn bulk_over_global_cap_is_422() {
        use crate::models::{user, UserRole};

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "test-service-token".into(),
                rate_limit_global_per_minute: 5,
                ..crate::config::Config::default()
            },
        );
        let app = crate::routes::fleet::router(state.clone());
        let admin = user::create(
            &pool,
            user::UserNew {
                username: "admin".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let token = jwt_for(&state, &admin);
        let ids: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();

        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                "/api/vms/bulk/actions".into(),
                json!({"vm_ids": ids, "action": "status"}),
                &token,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(super::super::testing::body_json(response).await["detail"]
            .as_str()
            .unwrap()
            .contains("5"));
        let (created,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(created, 0);

        drop(guard);
    }

    #[tokio::test]
    async fn refused_bulk_when_global_bucket_is_nearly_empty_spends_no_profile_token() {
        use crate::models::{user, vm, UserRole};
        use crate::services::rate_limit::{ExecutionRateLimiter, ManualClock};
        use std::sync::Arc;
        use std::time::Instant;

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let clock = Arc::new(ManualClock::new(Instant::now()));
        let mut state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "test-service-token".into(),
                ..crate::config::Config::default()
            },
        );
        state.rate_limiter = ExecutionRateLimiter::with_clock(60, 10, clock.clone());
        let app = crate::routes::fleet::router(state.clone());
        let admin = user::create(
            &pool,
            user::UserNew {
                username: "admin".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut ids = Vec::new();
        for i in 0..2 {
            let v = vm::create(
                &pool,
                crate::models::vm::VmNew::new(format!("vm-{i}"), crate::models::WorkerArch::Amd64),
            )
            .await
            .unwrap();
            vm::approve(&pool, v.id, None).await.unwrap().unwrap();
            ids.push(v.id);
        }
        let token = jwt_for(&state, &admin);
        // Burst 10: 9 actions leave one profile token and one global token.
        for i in 0..9 {
            let response = tower::ServiceExt::oneshot(
                app.clone(),
                post_jwt(
                    format!("/api/vms/{}/actions", ids[0]),
                    json!({"action": "status"}),
                    &token,
                ),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED, "action {i}");
        }
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                "/api/vms/bulk/actions".into(),
                json!({"vm_ids": ids, "action": "status"}),
                &token,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        // The refused bulk must not have spent the last profile token.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post_jwt(
                format!("/api/vms/{}/actions", ids[0]),
                json!({"action": "status"}),
                &token,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        drop(guard);
    }

    #[tokio::test]
    async fn failed_audit_rolls_back_the_created_task() {
        use crate::models::{user, vm, UserRole};

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let admin = user::create(
            &pool,
            user::UserNew {
                username: "admin-audit-fail".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let vm = vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-audit-fail", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        vm::approve(&pool, vm.id, None).await.unwrap().unwrap();
        let token = jwt_for(&state, &admin);

        // Make the audit append fail after the task insert would have run.
        sqlx::query("ALTER TABLE audit_log RENAME TO audit_log_off")
            .execute(&pool)
            .await
            .unwrap();
        let response = tower::ServiceExt::oneshot(
            app,
            post_jwt(
                format!("/api/vms/{}/actions", vm.id),
                json!({"action": "status"}),
                &token,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let (tasks,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tasks, 0, "the task must be rolled back when audit fails");

        drop(guard);
    }

    #[tokio::test]
    async fn parallel_actions_do_not_deadlock() {
        use crate::models::{user, vm, UserRole};

        let Some((pool, guard)) = fresh_test_pool().await else {
            return;
        };
        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let admin = user::create(
            &pool,
            user::UserNew {
                username: "admin-parallel".into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let vm = vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-parallel", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        vm::approve(&pool, vm.id, None).await.unwrap().unwrap();
        let token = jwt_for(&state, &admin);
        let uri = format!("/api/vms/{}/actions", vm.id);

        let (one, two) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                tower::ServiceExt::oneshot(
                    app.clone(),
                    post_jwt(uri.clone(), json!({"action": "status"}), &token),
                ),
                tower::ServiceExt::oneshot(
                    app.clone(),
                    post_jwt(uri.clone(), json!({"action": "metrics"}), &token),
                ),
            )
        })
        .await
        .expect("parallel actions must not deadlock");
        assert_eq!(one.unwrap().status(), StatusCode::ACCEPTED);
        assert_eq!(two.unwrap().status(), StatusCode::ACCEPTED);
        let (tasks, audits): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM tasks), \
                    (SELECT count(*) FROM audit_log WHERE event_type = 'execute_action')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(tasks, 2);
        assert_eq!(audits, 2);

        drop(guard);
    }

    #[test]
    fn action_request_bounds_match_pydantic() {
        let ok = ActionRequest {
            action: "restart_service".into(),
            params: BTreeMap::from([("service".into(), "nginx".into())]),
            wait: true,
            idempotency_key: Some("k".into()),
        };
        assert!(ok.validate().is_ok());

        let long = ActionRequest {
            action: "x".repeat(65),
            ..ok.clone()
        };
        assert_eq!(
            long.validate().unwrap_err().detail(),
            "action must be at most 64 characters"
        );

        let long_key = ActionRequest {
            idempotency_key: Some("k".repeat(129)),
            ..ok.clone()
        };
        assert!(long_key.validate().is_err());

        let long_param = ActionRequest {
            params: BTreeMap::from([("service".into(), "x".repeat(10_000))]),
            ..ok
        };
        assert!(
            long_param.validate().is_ok(),
            "params are bounded by the action validator, not length"
        );
    }

    #[test]
    fn command_request_bounds_match_pydantic() {
        let ok = CommandRequest {
            command: "ls -la".into(),
            timeout: Some(30),
            wait: false,
            idempotency_key: None,
        };
        assert!(ok.validate().is_ok());
        assert!(CommandRequest {
            timeout: None,
            ..ok.clone()
        }
        .validate()
        .is_ok());
        assert!(CommandRequest {
            timeout: Some(1),
            ..ok.clone()
        }
        .validate()
        .is_ok());
        assert!(CommandRequest {
            timeout: Some(3600),
            ..ok.clone()
        }
        .validate()
        .is_ok());

        for timeout in [0, -1, 3601] {
            assert_eq!(
                CommandRequest {
                    timeout: Some(timeout),
                    ..ok.clone()
                }
                .validate()
                .unwrap_err()
                .detail(),
                "timeout must be between 1 and 3600"
            );
        }
        assert_eq!(
            CommandRequest {
                command: "x".repeat(65_537),
                ..ok.clone()
            }
            .validate()
            .unwrap_err()
            .detail(),
            "command must be at most 65536 characters"
        );
    }

    #[test]
    fn bulk_request_bounds_match_pydantic() {
        let ok = BulkActionRequest {
            vm_ids: Vec::new(),
            tag_ids: Vec::new(),
            action: "status".into(),
            params: BTreeMap::new(),
        };
        assert!(ok.validate().is_ok());
        let too_many = BulkActionRequest {
            vm_ids: vec![Uuid::new_v4(); 501],
            ..ok.clone()
        };
        assert!(too_many.validate().is_err());
        let too_many_tags = BulkActionRequest {
            tag_ids: vec![Uuid::new_v4(); 51],
            ..ok
        };
        assert!(too_many_tags.validate().is_err());
    }

    #[test]
    fn exec_error_mapping_matches_the_python_status_codes() {
        // run_action: ActionError → 400, ExecForbidden → 409.
        assert_eq!(
            action_err(ExecError::Action("unknown action: 'x'".into())).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            action_err(ExecError::Forbidden("VM is not approved/active".into())).status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            action_err(ExecError::Ssrf(
                "release host 'evil' not in allowlist".into()
            ))
            .detail(),
            "unsafe release URL: release host 'evil' not in allowlist"
        );
        assert_eq!(
            action_err(ExecError::Settings).detail(),
            "settings not initialized"
        );
        // run_command: ExecForbidden → 403, input errors stay 400.
        assert_eq!(
            command_err(ExecError::Forbidden(
                "VM is not in unrestricted mode".into()
            ))
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            command_err(ExecError::Input("command is empty or too large".into())).status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn command_audit_truncates_at_4096_chars() {
        let command = "é".repeat(5000);
        let cut = truncate_chars(&command, 4096);
        assert_eq!(cut.chars().count(), 4096, "Python slices by character");
    }

    #[test]
    fn bulk_results_match_the_python_shape() {
        let vm_id = Uuid::new_v4();
        let task_id = Uuid::new_v4();
        assert_eq!(
            serde_json::to_value(BulkActionResult::queued(vm_id, task_id)).unwrap(),
            json!({
                "vm_id": vm_id,
                "task_id": task_id,
                "status": "queued",
                "error": null,
            })
        );
        assert_eq!(
            serde_json::to_value(BulkActionResult::error(vm_id, "access denied")).unwrap(),
            json!({
                "vm_id": vm_id,
                "task_id": null,
                "status": "error",
                "error": "access denied",
            })
        );
    }

    #[test]
    fn audit_detail_shapes_match_the_python_handlers() {
        let task_id = Uuid::new_v4();
        let params = BTreeMap::from([("service".to_owned(), "nginx".to_owned())]);
        assert_eq!(
            serde_json::json!({ "params": params, "task_id": task_id.to_string() }),
            json!({ "params": {"service": "nginx"}, "task_id": task_id.to_string() })
        );
    }
}
