//! Browser automation route: `POST /api/vms/{vm_id}/browser` queues a
//! `browser` task — an ordered list of steps (navigate, click, type, eval,
//! screenshot, get_text, get_html, wait_for) executed by a Linux worker that
//! drives a local Obscura headless-browser process over CDP. hub-rs extension
//! (migration 0004); no Python-hub counterpart.
//!
//! Same guard chain as `run_command`: `rate_limit_exec` (operator+admin RBAC
//! and the shared per-principal execution throttle), the body-size cap, the
//! M-1 VM-access guard, then the service-layer validation. The audit entry
//! records the step COUNT — never the step content (a `type` step can carry
//! credentials into a login form).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::ApiError;
use crate::services::rate_limit::CounterKind;

use super::audit::{entry, notify_committed, record, record_in_tx};
use super::execution::{maybe_wait, require_vm_access};
use super::tasks::{self, ExecError, TaskOut};
use super::{
    client_ip, consume_exec_rate, db_err, enforce_body_size, load_vm, map_json_rejection,
    map_path_rejection, peer_addr, require_admin, require_operator, FleetState, Peer, RouteError,
};

/// Upper bound for the whole-task timeout — the worker enforces the same cap
/// (it refuses to keep an Obscura process alive longer).
pub const BROWSER_MAX_TIMEOUT_SECONDS: i64 = 300;

/// Default whole-task timeout (seconds) when the request omits one.
fn default_browser_timeout() -> i64 {
    120
}

/// `BrowserRequest` — the steps array plus the whole-task timeout.
///
/// ```json
/// {
///   "steps": [
///     { "action": "navigate", "url": "https://example.com" },
///     { "action": "click", "selector": "#button" },
///     { "action": "type", "selector": "#input", "text": "hello" },
///     { "action": "eval", "js": "document.title" },
///     { "action": "screenshot", "format": "jpeg", "quality": 80 },
///     { "action": "get_text" },
///     { "action": "get_html" },
///     { "action": "wait_for", "selector": "#result", "timeout_ms": 5000 }
///   ],
///   "timeout": 120
/// }
/// ```
///
/// The steps are kept as raw JSON here: their shape is validated by the
/// service layer (`models::task::validate_browser_steps` + the payload cap),
/// never interpreted by the hub.
#[derive(Debug, Clone, Deserialize)]
pub struct BrowserRequest {
    pub steps: serde_json::Value,
    #[serde(default = "default_browser_timeout")]
    pub timeout: i64,
    #[serde(default)]
    pub wait: bool,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

impl BrowserRequest {
    /// Field bounds the route itself enforces (the steps are validated by the
    /// service layer).
    fn validate(&self) -> Result<(), RouteError> {
        if !(1..=BROWSER_MAX_TIMEOUT_SECONDS).contains(&self.timeout) {
            return Err(ApiError::unprocessable_entity(format!(
                "timeout must be between 1 and {BROWSER_MAX_TIMEOUT_SECONDS}"
            ))
            .into());
        }
        if let Some(key) = &self.idempotency_key {
            if key.chars().count() > 128 {
                return Err(ApiError::unprocessable_entity(
                    "idempotency_key must be at most 128 characters",
                )
                .into());
            }
        }
        Ok(())
    }
}

/// `POST /api/vms/{vm_id}/browser` + `POST /api/vms/bulk/actions` is not
/// offered for browser tasks (each VM runs its own Obscura; bulk browser
/// runs would multiply memory use unpredictably).
pub fn router(state: FleetState) -> Router {
    Router::new()
        .route("/api/vms/{vm_id}/browser", post(run_browser))
        .route(
            "/api/vms/{vm_id}/browser-install",
            post(run_browser_install),
        )
        .route("/api/browser-engine/check", post(check_browser_engine))
        .route("/api/browser-engine/approve", post(approve_browser_engine))
        .route("/api/browser-engine/dismiss", post(dismiss_browser_engine))
        .with_state(state)
}

/// `POST /api/vms/{vm_id}/browser-install` — queue the engine install.
/// Admin-only (an admin decides which VMs carry a ~70 MiB third-party
/// browser engine), audited with the pinned version. The body is empty:
/// the pinned release coordinates live in the fleet settings.
async fn run_browser_install(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    path: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let principal = require_admin(&state, &headers, ip.as_deref()).await?;
    let Path(vm_id) = path.map_err(map_path_rejection)?;
    let vm = load_vm(&state, vm_id).await?;

    let mut tx = state.pool.begin().await.map_err(|e| db_err(e.into()))?;
    let (task, version) =
        tasks::create_browser_install_task_tx(&mut tx, &state, &vm, &principal.actor_id)
            .await
            .map_err(browser_err)?;

    // Audited with the pinned version only — no secrets exist in this
    // payload, but the entry stays as lean as every other task creation.
    let mut new = entry(
        principal.actor_type,
        &principal.actor_id,
        "browser_install_task",
    );
    new.vm_id = Some(vm.id);
    new.detail = serde_json::json!({
        "version": version,
        "task_id": task.id.to_string(),
    });
    new.source_ip = ip;
    let audit_row = record_in_tx(&mut tx, new).await.map_err(db_err)?;
    tx.commit().await.map_err(|e| db_err(e.into()))?;
    notify_committed(&audit_row);
    state.events.notify_queue_on_commit(&vm.id.to_string());

    Ok((StatusCode::ACCEPTED, Json(TaskOut::from(task))))
}

async fn run_browser(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    path: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
    body: Result<Json<BrowserRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let principal = require_operator(&state, &headers, ip.as_deref()).await?;
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let Path(vm_id) = path.map_err(map_path_rejection)?;
    let body = body.map_err(map_json_rejection)?.0;
    body.validate()?;
    // Authorization before existence (no VM-existence oracle).
    require_vm_access(&state, &principal, vm_id).await?;
    consume_exec_rate(&state, &principal, CounterKind::Browser, &[vm_id], 1, 1)?;
    let vm = load_vm(&state, vm_id).await?;

    let mut tx = state.pool.begin().await.map_err(|e| db_err(e.into()))?;
    let (task, step_count) = tasks::create_browser_task_tx(
        &mut tx,
        &vm,
        &body.steps,
        body.timeout,
        &principal.actor_id,
        body.idempotency_key.as_deref(),
    )
    .await
    .map_err(browser_err)?;

    // Audited with the step count only — a `type` step can carry a password
    // into a login form, so the step content never reaches the audit chain.
    let mut new = entry(principal.actor_type, &principal.actor_id, "browser_task");
    new.vm_id = Some(vm.id);
    new.detail = serde_json::json!({
        "step_count": step_count,
        "timeout": body.timeout,
        "task_id": task.id.to_string(),
    });
    new.source_ip = ip;
    let audit_row = record_in_tx(&mut tx, new).await.map_err(db_err)?;
    tx.commit().await.map_err(|e| db_err(e.into()))?;
    notify_committed(&audit_row);
    state.events.notify_queue_on_commit(&vm.id.to_string());

    let task = maybe_wait(&state, task, body.wait).await;
    Ok((StatusCode::ACCEPTED, Json(TaskOut::from(task))))
}

/// `POST /api/browser-engine/check` — trigger an immediate update check
/// (admin only). Records a proposal without changing the pin. Returns
/// `{"result": "up to date: v0.2.4"}`, `{"result": "proposed: v0.2.5"}` (or
/// an error detail).
async fn check_browser_engine(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let _principal = require_admin(&state, &headers, ip.as_deref()).await?;
    let result = crate::services::browser_engine::check_for_update(&state.pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(serde_json::json!({ "result": result })))
}

#[derive(Debug, Deserialize)]
struct ApproveEngineRequest {
    version: String,
    sha256_amd64: String,
    sha256_arm64: String,
}

/// `POST /api/browser-engine/approve` — human admin only. The body must match
/// the current proposal exactly; the pin changes and the proposal is cleared
/// in one transaction, audited as `browser_engine_approved`.
async fn approve_browser_engine(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    body: Result<Json<ApproveEngineRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let principal = require_admin(&state, &headers, ip.as_deref()).await?;
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let body = body.map_err(map_json_rejection)?.0;
    let updated_by = principal.user.as_ref().map(|u| u.id);
    let approved = crate::services::browser_engine::approve_proposal(
        &state.pool,
        &body.version,
        &body.sha256_amd64,
        &body.sha256_arm64,
        updated_by,
    )
    .await
    .map_err(|e| match e {
        crate::db::DbError::Conflict(detail) => RouteError::from(ApiError::conflict(detail)),
        other => db_err(other),
    })?;
    let mut new = entry(
        principal.actor_type,
        &principal.actor_id,
        "browser_engine_approved",
    );
    new.detail = serde_json::json!({
        "old_version": approved.old_version,
        "old_sha256_amd64": approved.old_sha256_amd64,
        "old_sha256_arm64": approved.old_sha256_arm64,
        "new_version": approved.new_version,
        "new_sha256_amd64": approved.new_sha256_amd64,
        "new_sha256_arm64": approved.new_sha256_arm64,
    });
    new.source_ip = ip;
    record(&state.pool, new).await.map_err(db_err)?;
    Ok(Json(serde_json::json!({
        "result": "approved",
        "version": approved.new_version,
    })))
}

/// `POST /api/browser-engine/dismiss` — human admin only. The body must match
/// the current proposal exactly; the proposal is cleared and its content
/// remembered so the same release is not reproposed, audited as
/// `browser_engine_dismissed`.
async fn dismiss_browser_engine(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: Peer,
    body: Result<Json<ApproveEngineRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, peer_addr(peer));
    let principal = require_admin(&state, &headers, ip.as_deref()).await?;
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let body = body.map_err(map_json_rejection)?.0;
    crate::services::browser_engine::dismiss_proposal(
        &state.pool,
        &body.version,
        &body.sha256_amd64,
        &body.sha256_arm64,
    )
    .await
    .map_err(|e| match e {
        crate::db::DbError::Conflict(detail) => RouteError::from(ApiError::conflict(detail)),
        other => db_err(other),
    })?;
    let mut new = entry(
        principal.actor_type,
        &principal.actor_id,
        "browser_engine_dismissed",
    );
    new.detail = serde_json::json!({
        "version": body.version,
        "sha256_amd64": body.sha256_amd64,
        "sha256_arm64": body.sha256_arm64,
    });
    new.source_ip = ip;
    record(&state.pool, new).await.map_err(db_err)?;
    Ok(Json(serde_json::json!({ "result": "dismissed" })))
}

/// `ExecError` → the status codes `run_browser` answers (mirrors
/// `run_command`: input errors 400, state refusals 403).
fn browser_err(err: ExecError) -> RouteError {
    match err {
        ExecError::Input(detail) => ApiError::bad_request(detail),
        ExecError::Forbidden(detail) => ApiError::forbidden(detail),
        ExecError::Conflict(detail) => ApiError::conflict(detail),
        ExecError::Db(db) => return db_err(db),
        // The browser path never raises these, but map them the way the
        // sibling execution routes do rather than silently dropping them.
        ExecError::Action(detail) => ApiError::bad_request(detail),
        ExecError::Ssrf(detail) => ApiError::bad_request(format!("unsafe release URL: {detail}")),
        ExecError::Settings => ApiError::internal("settings not initialized"),
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn browser_request_bounds() {
        let ok = BrowserRequest {
            steps: json!([{ "action": "get_text" }]),
            timeout: 120,
            wait: false,
            idempotency_key: None,
        };
        assert!(ok.validate().is_ok());
        // The default timeout kicks in at deserialization.
        let req: BrowserRequest = serde_json::from_value(json!({ "steps": [] })).expect("parse");
        assert_eq!(req.timeout, default_browser_timeout());
        assert!(!req.wait);

        for timeout in [0, -1, 301, 3600] {
            let err = BrowserRequest {
                timeout,
                ..ok.clone()
            }
            .validate()
            .unwrap_err();
            assert_eq!(
                err.detail(),
                "timeout must be between 1 and 300",
                "timeout {timeout}"
            );
        }
        // Boundary values pass.
        for timeout in [1, 300] {
            assert!(BrowserRequest {
                timeout,
                ..ok.clone()
            }
            .validate()
            .is_ok());
        }

        let err = BrowserRequest {
            idempotency_key: Some("k".repeat(129)),
            ..ok.clone()
        }
        .validate()
        .unwrap_err();
        assert_eq!(
            err.detail(),
            "idempotency_key must be at most 128 characters"
        );
    }

    #[test]
    fn browser_error_mapping_matches_run_command() {
        assert_eq!(
            browser_err(ExecError::Input("steps must be a JSON array".into())).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            browser_err(ExecError::Forbidden("VM is not approved/active".into())).status(),
            StatusCode::FORBIDDEN
        );
        // DB failures stay a bare 500 (L-2: no sqlx detail reaches the client).
        let err = browser_err(ExecError::Db(crate::db::DbError::Conflict("detail".into())));
        assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.detail(), "internal error");
    }

    /// The audit detail commits the step COUNT and the task id — a `type`
    /// step's text (a password) must never be serialized into it.
    #[test]
    fn audit_detail_never_contains_step_content() {
        let detail = serde_json::json!({
            "step_count": 3,
            "timeout": 120,
            "task_id": Uuid::new_v4().to_string(),
        });
        let serialized = serde_json::to_string(&detail).unwrap();
        assert_eq!(detail["step_count"], 3);
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("steps"));
    }

    /// The documented wire shape round-trips through the request type.
    #[test]
    fn documented_payload_parses() {
        let body: BrowserRequest = serde_json::from_value(json!({
            "steps": [
                { "action": "navigate", "url": "https://example.com" },
                { "action": "click", "selector": "#button" },
                { "action": "type", "selector": "#input", "text": "hello" },
                { "action": "eval", "js": "document.title" },
                { "action": "screenshot", "format": "jpeg", "quality": 80 },
                { "action": "get_text" },
                { "action": "get_html" },
                { "action": "wait_for", "selector": "#result", "timeout_ms": 5000 }
            ],
            "timeout": 120
        }))
        .expect("parse");
        assert_eq!(body.timeout, 120);
        assert!(crate::models::task::validate_browser_steps(&body.steps).is_ok());
    }

    /// The install route never checks GitHub: an empty pin is a 409 with a
    /// clear message instead of an implicit fetch/re-pin.
    #[tokio::test]
    async fn browser_install_without_approved_engine_is_conflict() {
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
        crate::models::setting::upsert(&pool, crate::models::setting::SettingValues::default())
            .await
            .expect("seed settings");

        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let vm = crate::models::vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-no-pin", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .unwrap()
            .unwrap();
        let admin = crate::models::user::create(
            &pool,
            crate::models::user::UserNew {
                username: "admin-no-pin".into(),
                password_hash: Some("h".into()),
                role: crate::models::UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let token = state
            .security
            .jwt()
            .create_access_token(
                &admin.id.to_string(),
                admin.role.as_str(),
                60,
                admin.session_epoch,
            )
            .unwrap();
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/api/vms/{}/browser-install", vm.id))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            super::super::testing::body_json(response).await,
            json!({"detail": "no approved engine version"})
        );
        drop(guard);
    }

    #[tokio::test]
    async fn browser_engine_approve_and_dismiss_require_exact_human_admin() {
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

        let old_amd = "a".repeat(64);
        let old_arm = "b".repeat(64);
        let new_amd = "c".repeat(64);
        let new_arm = "d".repeat(64);
        crate::models::setting::upsert(
            &pool,
            crate::models::setting::SettingValues {
                browser_engine_version: "v0.2.4".into(),
                browser_engine_sha256_amd64: old_amd.clone(),
                browser_engine_sha256_arm64: old_arm.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE settings SET browser_engine_proposal_version = 'v0.2.5', \
             browser_engine_proposal_sha256_amd64 = $1, \
             browser_engine_proposal_sha256_arm64 = $2, \
             browser_engine_proposal_at = now() WHERE id = 1",
        )
        .bind(&new_amd)
        .bind(&new_arm)
        .execute(&pool)
        .await
        .unwrap();

        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let mk_user = |name: &str, role: crate::models::UserRole| crate::models::user::UserNew {
            username: name.into(),
            password_hash: Some("h".into()),
            role,
            is_active: true,
            ..Default::default()
        };
        let admin = crate::models::user::create(
            &pool,
            mk_user("admin-approve", crate::models::UserRole::Admin),
        )
        .await
        .unwrap();
        let operator = crate::models::user::create(
            &pool,
            mk_user("op-approve", crate::models::UserRole::Operator),
        )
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
        let post = |uri: &str, body: serde_json::Value, token: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let body_json = super::super::testing::body_json;

        // An operator (non-admin) is refused.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                "/api/browser-engine/approve",
                json!({"version": "v0.2.5", "sha256_amd64": new_amd, "sha256_arm64": new_arm}),
                &token(&operator),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // A coordinate that does not match the current proposal is a 409 and
        // changes nothing.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                "/api/browser-engine/approve",
                json!({"version": "v0.2.5", "sha256_amd64": "e".repeat(64), "sha256_arm64": new_arm}),
                &token(&admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let row = crate::models::setting::get_settings_row(&pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.browser_engine_version, "v0.2.4");
        assert_eq!(row.browser_engine_proposal_version, "v0.2.5");

        // The exact proposal is approved, the pin changes and the proposal is
        // cleared in the same transaction.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                "/api/browser-engine/approve",
                json!({"version": "v0.2.5", "sha256_amd64": new_amd, "sha256_arm64": new_arm}),
                &token(&admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let row = crate::models::setting::get_settings_row(&pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.browser_engine_version, "v0.2.5");
        assert_eq!(row.browser_engine_sha256_amd64, new_amd);
        assert_eq!(row.browser_engine_sha256_arm64, new_arm);
        assert_eq!(row.browser_engine_proposal_version, "");
        assert_eq!(row.browser_engine_proposal_sha256_amd64, "");
        assert_eq!(row.browser_engine_proposal_sha256_arm64, "");
        assert!(row.browser_engine_proposal_at.is_none());

        let (event_type, detail): (String, serde_json::Value) = sqlx::query_as(
            "SELECT event_type, detail FROM audit_log \
             WHERE event_type = 'browser_engine_approved' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(event_type, "browser_engine_approved");
        assert_eq!(detail["old_version"], json!("v0.2.4"));
        assert_eq!(detail["old_sha256_amd64"], json!(old_amd));
        assert_eq!(detail["old_sha256_arm64"], json!(old_arm));
        assert_eq!(detail["new_version"], json!("v0.2.5"));
        assert_eq!(detail["new_sha256_amd64"], json!(new_amd));
        assert_eq!(detail["new_sha256_arm64"], json!(new_arm));
        assert!(crate::services::audit_anchor::is_sensitive_event(
            "browser_engine_approved"
        ));

        // No proposal left: approving again is a 409.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                "/api/browser-engine/approve",
                json!({"version": "v0.2.5", "sha256_amd64": new_amd, "sha256_arm64": new_arm}),
                &token(&admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        // Dismiss: non-admin refused, admin clears the proposal and remembers
        // its content.
        let dismiss_amd = "e".repeat(64);
        let dismiss_arm = "f".repeat(64);
        sqlx::query(
            "UPDATE settings SET browser_engine_proposal_version = 'v0.2.6', \
             browser_engine_proposal_sha256_amd64 = $1, \
             browser_engine_proposal_sha256_arm64 = $2, \
             browser_engine_proposal_at = now() WHERE id = 1",
        )
        .bind(&dismiss_amd)
        .bind(&dismiss_arm)
        .execute(&pool)
        .await
        .unwrap();
        let dismiss_body = json!({
            "version": "v0.2.6",
            "sha256_amd64": dismiss_amd,
            "sha256_arm64": dismiss_arm,
        });
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                "/api/browser-engine/dismiss",
                dismiss_body.clone(),
                &token(&operator),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // A coordinate that does not match the current proposal is a 409 and
        // leaves the proposal intact.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                "/api/browser-engine/dismiss",
                json!({
                    "version": "v0.2.6",
                    "sha256_amd64": "1".repeat(64),
                    "sha256_arm64": dismiss_arm,
                }),
                &token(&admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let row = crate::models::setting::get_settings_row(&pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.browser_engine_proposal_version, "v0.2.6");
        assert_eq!(row.browser_engine_proposal_sha256_amd64, dismiss_amd);
        assert_eq!(row.browser_engine_proposal_sha256_arm64, dismiss_arm);
        assert_eq!(row.browser_engine_dismissed_version, "");

        // The exact proposal is dismissed, cleared and remembered, and the
        // refusal is audited with its version and both digests.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                "/api/browser-engine/dismiss",
                dismiss_body.clone(),
                &token(&admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let _ = body_json(response).await;
        let row = crate::models::setting::get_settings_row(&pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.browser_engine_proposal_version, "");
        assert_eq!(row.browser_engine_proposal_sha256_amd64, "");
        assert_eq!(row.browser_engine_proposal_sha256_arm64, "");
        assert!(row.browser_engine_proposal_at.is_none());
        assert_eq!(row.browser_engine_dismissed_version, "v0.2.6");
        assert_eq!(row.browser_engine_dismissed_sha256_amd64, dismiss_amd);
        assert_eq!(row.browser_engine_dismissed_sha256_arm64, dismiss_arm);

        let (event_type, detail): (String, serde_json::Value) = sqlx::query_as(
            "SELECT event_type, detail FROM audit_log \
             WHERE event_type = 'browser_engine_dismissed' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(event_type, "browser_engine_dismissed");
        assert_eq!(detail["version"], json!("v0.2.6"));
        assert_eq!(detail["sha256_amd64"], json!(dismiss_amd));
        assert_eq!(detail["sha256_arm64"], json!(dismiss_arm));

        // No proposal left: dismissing again is a 409.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post("/api/browser-engine/dismiss", dismiss_body, &token(&admin)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        drop(guard);
    }

    /// End-to-end exercise against a live PostgreSQL (skipped unless
    /// `HUGINN_TEST_DATABASE_URL` is set, like the execution live test):
    /// the IDOR guard, the RBAC gate, step validation, the queued payload
    /// shape, and the audit entry (step count, never step content).
    /// A task creation and its audit entry commit in one transaction: when
    /// the audit append fails, no task row survives and the worker is not
    /// woken.
    #[tokio::test]
    async fn browser_task_rolls_back_when_audit_fails() {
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
        let vm = crate::models::vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-audit-fail", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .unwrap()
            .unwrap();
        crate::models::vm::set_browser_enabled(&pool, vm.id, true)
            .await
            .unwrap()
            .unwrap();
        let operator = crate::models::user::create(
            &pool,
            crate::models::user::UserNew {
                username: "audit-fail-op".into(),
                password_hash: Some("h".into()),
                role: crate::models::UserRole::Operator,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        crate::models::user::replace_vm_access(&pool, operator.id, &[vm.id])
            .await
            .unwrap();
        let token = state
            .security
            .jwt()
            .create_access_token(
                &operator.id.to_string(),
                operator.role.as_str(),
                60,
                operator.session_epoch,
            )
            .unwrap();

        let waiter = state.events.subscribe_queue(&vm.id.to_string());
        sqlx::query("ALTER TABLE audit_log RENAME TO audit_log_unavailable")
            .execute(&pool)
            .await
            .unwrap();
        let response = tower::ServiceExt::oneshot(
            app,
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/vms/{}/browser", vm.id))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::from(
                    json!({"steps": [{ "action": "get_text" }]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let (tasks,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tasks, 0, "a failed audit must roll the task back");
        assert!(
            !waiter.wait(std::time::Duration::from_millis(50)).await,
            "the worker must not be woken before the audit commits"
        );
        drop(guard);
    }

    #[tokio::test]
    async fn browser_endpoint_guards_queues_and_audits() {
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

        // The settings singleton (the install endpoint pins the engine from
        // it): seed it with the migration-0005 defaults — v0.2.4 and the
        // per-arch release digests.
        let values = crate::models::setting::SettingValues {
            browser_engine_version: "v0.2.4".into(),
            browser_engine_sha256_amd64:
                "757e7b597ba5cdd53af9fc701e0a9b80f0a8d788f545d4f82ec9ad32db77f000".into(),
            browser_engine_sha256_arm64:
                "d9ba3719c2442a227567d7664b5505b38ab68236f3f5388884eee2e27f55db28".into(),
            ..crate::models::setting::SettingValues::default()
        };
        crate::models::setting::upsert(&pool, values)
            .await
            .expect("seed settings");

        let state = FleetState::new(pool.clone(), crate::config::Config::default());
        let app = crate::routes::fleet::router(state.clone());
        let body_json = super::super::testing::body_json;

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
        let make_user =
            |username: &str, role: crate::models::UserRole| crate::models::user::UserNew {
                username: username.into(),
                password_hash: Some("h".into()),
                role,
                is_active: true,
                ..Default::default()
            };
        let ungranted = crate::models::user::create(
            &pool,
            make_user("no-grant", crate::models::UserRole::Operator),
        )
        .await
        .unwrap();
        let granted = crate::models::user::create(
            &pool,
            make_user("has-grant", crate::models::UserRole::Operator),
        )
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
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let steps = json!([
            { "action": "navigate", "url": "https://example.com" },
            { "action": "type", "selector": "#pw", "text": "hunter2" },
        ]);
        let uri = format!("/api/vms/{}/browser", vm.id);

        // 1. The M-1 VM-access guard: an operator without a grant gets 403 and
        //    nothing is queued.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(uri.clone(), json!({ "steps": steps }), &token(&ungranted)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "access to this VM denied"})
        );

        // 2. The capability gate: browser automation is off by default — a
        //    granted operator is refused until an admin enables it (the gate
        //    runs before input validation, mirroring the exec-mode gate's
        //    ordering in create_command_task).
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(uri.clone(), json!({ "steps": steps }), &token(&granted)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            body_json(response).await["detail"]
                .as_str()
                .unwrap()
                .contains("browser automation is disabled"),
            "the disabled-capability refusal must name the gate"
        );

        // 3. An admin flips the toggle (audited `toggle_browser`).
        let admin = crate::models::user::create(
            &pool,
            make_user("admin-browser", crate::models::UserRole::Admin),
        )
        .await
        .unwrap();
        let put = |uri: String, body: serde_json::Value, token: &str| {
            axum::http::Request::builder()
                .method("PUT")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        // The toggle is admin-only: the operator gets 403.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            put(
                format!("/api/vms/{}/browser-enabled", vm.id),
                json!({ "enabled": true }),
                &token(&granted),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            put(
                format!("/api/vms/{}/browser-enabled", vm.id),
                json!({ "enabled": true }),
                &token(&admin),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["browser_enabled"], true);
        let (event_type, detail): (String, serde_json::Value) = sqlx::query_as(
            "SELECT event_type, detail FROM audit_log \
             WHERE event_type = 'toggle_browser' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(event_type, "toggle_browser");
        assert_eq!(detail["enabled"], true);

        // 4. With the capability on, bad steps are a 400 with the
        //    validator's reason.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                uri.clone(),
                json!({ "steps": [{ "action": "navigate", "url": "file:///etc/passwd" }] }),
                &token(&granted),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(body_json(response).await["detail"]
            .as_str()
            .unwrap()
            .contains("http(s)://"));

        // 5. A granted operator queues a `browser` task with the documented
        //    payload shape and gets a 202 + TaskOut.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(
                uri.clone(),
                json!({ "steps": steps, "timeout": 60 }),
                &token(&granted),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let out = body_json(response).await;
        assert_eq!(out["type"], "browser");
        assert_eq!(out["status"], "pending");
        let task_id: Uuid = out["id"].as_str().unwrap().parse().unwrap();
        let (task_type, payload): (String, serde_json::Value) =
            sqlx::query_as("SELECT type::text, payload FROM tasks WHERE id = $1")
                .bind(task_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(task_type, "browser");
        assert_eq!(payload["timeout"], 60);
        assert_eq!(payload["steps"].as_array().unwrap().len(), 2);

        // 6. The audit entry commits the step count — never the typed text.
        let (event_type, detail): (String, serde_json::Value) = sqlx::query_as(
            "SELECT event_type, detail FROM audit_log \
             WHERE event_type = 'browser_task' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(event_type, "browser_task");
        assert_eq!(detail["step_count"], 2);
        assert_eq!(detail["task_id"], task_id.to_string());
        assert!(
            !detail.to_string().contains("hunter2"),
            "typed text must never reach the audit chain"
        );

        // 7. The engine install endpoint is admin-only: an operator gets 403.
        let install_uri = format!("/api/vms/{}/browser-install", vm.id);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(install_uri.clone(), json!({}), &token(&granted)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // 8. An admin queues a `browser_install` task carrying the pinned
        //    release coordinates from the settings row (migration 0005
        //    defaults: v0.2.4 + the per-arch SHA-256 map).
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            post(install_uri.clone(), json!({}), &token(&admin)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let out = body_json(response).await;
        assert_eq!(out["type"], "browser_install");
        let install_id: Uuid = out["id"].as_str().unwrap().parse().unwrap();
        let (task_type, payload): (String, serde_json::Value) =
            sqlx::query_as("SELECT type::text, payload FROM tasks WHERE id = $1")
                .bind(install_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(task_type, "browser_install");
        assert_eq!(payload["version"], "v0.2.4");
        for arch in ["amd64", "arm64"] {
            let digest = payload["sha256"][arch].as_str().unwrap();
            assert_eq!(digest.len(), 64, "{arch} sha256 must be pinned");
            assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        }
        // The install creation is audited with the pinned version.
        let (event_type, detail): (String, serde_json::Value) = sqlx::query_as(
            "SELECT event_type, detail FROM audit_log \
             WHERE event_type = 'browser_install_task' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(event_type, "browser_install_task");
        assert_eq!(detail["version"], "v0.2.4");
        assert_eq!(detail["task_id"], install_id.to_string());

        drop(guard);
    }
}
