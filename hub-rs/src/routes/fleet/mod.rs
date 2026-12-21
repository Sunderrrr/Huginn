//! Fleet / execution / task / audit / event routes (port of
//! `hub/app/api/routes/{vms,execution,tasks,audit,events}.py`).
//!
//! | route                                   | Python handler                       |
//! |-----------------------------------------|--------------------------------------|
//! | `GET    /api/vms`                       | `vms.list_vms`                       |
//! | `GET    /api/vms/{vm_id}`               | `vms.get_vm`                         |
//! | `PUT    /api/vms/{vm_id}/tags`          | `vms.set_vm_tags`                    |
//! | `POST   /api/vms/{vm_id}/approve`       | `vms.approve_vm`                     |
//! | `PUT    /api/vms/{vm_id}/exec-mode`     | `vms.set_exec_mode`                  |
//! | `POST   /api/vms/{vm_id}/revoke`        | `vms.revoke_vm`                      |
//! | `DELETE /api/vms/{vm_id}`               | `vms.delete_vm`                      |
//! | `POST   /api/vms/bulk/actions`          | `execution.run_bulk_action`          |
//! | `POST   /api/vms/{vm_id}/actions`       | `execution.run_action`               |
//! | `POST   /api/vms/{vm_id}/commands`      | `execution.run_command`              |
//! | `POST   /api/vms/{vm_id}/update`        | `execution.trigger_update`           |
//! | `POST   /api/vms/{vm_id}/browser`       | `browser.run_browser` (hub-rs ext)   |
//! | `GET    /api/tasks/{task_id}`           | `tasks.get_task`                     |
//! | `GET    /api/tasks/{task_id}/wait`      | `tasks.wait_task`                    |
//! | `GET    /api/audit`                     | `audit.list_audit`                   |
//! | `GET    /api/audit/verify`              | `audit.verify_audit`                 |
//! | `GET    /api/events`                    | `events.events_stream` (SSE)         |
//!
//! This module owns the request plumbing the Python hub puts in
//! `app/api/deps.py` (principal/RBAC, VM access, the execution rate limit, the
//! body-size cap, `client_ip`) plus the wire shapes of `app/schemas/{vm,task,
//! audit,tag}.py`. The business rules of `app/services/tasks.py` (task
//! creation, action catalog, exec-mode gating, SSRF-safe release URLs) live in
//! [`tasks`].
//!
//! Everything routes through [`RouteError`], which renders exactly like
//! FastAPI's `HTTPException` ([`ApiError`]) and may carry response headers
//! (the `WWW-Authenticate: Bearer` challenge, which FastAPI sends on 401).

pub mod audit;
pub mod browser;
pub mod events;
pub mod execution;
pub mod tasks;
pub mod vms;

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Router;
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::config::Config;
use crate::db::DbError;
use crate::error::ApiError;
use crate::models::vm::VM;
use crate::security::SecurityConfig;
use crate::services::task_events::TaskEvents;

use events::EventBus;

// ---------------------------------------------------------------------------
// Datetime wire format
// ---------------------------------------------------------------------------

/// Datetimes render exactly like pydantic's JSON serializer: ISO 8601 with a
/// `Z` suffix and, when present, exactly six fractional digits
/// (`2024-05-01T12:34:56Z`, `2024-05-01T12:34:56.123456Z`).
pub mod ts {
    use chrono::{DateTime, Utc};
    use serde::Serializer;

    /// Format one timestamp the way `pydantic` serializes a UTC `datetime`.
    pub fn format_ts(dt: &DateTime<Utc>) -> String {
        let micros = dt.timestamp_subsec_micros();
        if micros == 0 {
            dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
        } else {
            format!("{}.{:06}Z", dt.format("%Y-%m-%dT%H:%M:%S"), micros)
        }
    }

    /// `#[serde(with = "ts")]` for a required timestamp.
    pub fn serialize<S: Serializer>(dt: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_ts(dt))
    }
}

/// `#[serde(with = "ts_opt")]` for `Option<DateTime<Utc>>` fields.
pub mod ts_opt {
    use super::ts::format_ts;
    use chrono::{DateTime, Utc};
    use serde::Serializer;

    pub fn serialize<S: Serializer>(dt: &Option<DateTime<Utc>>, s: S) -> Result<S::Ok, S::Error> {
        match dt {
            Some(dt) => s.serialize_str(&format_ts(dt)),
            None => s.serialize_none(),
        }
    }
}

// ---------------------------------------------------------------------------
// Python-compatible literals (error messages are compared byte-for-byte)
// ---------------------------------------------------------------------------

/// `repr()` of a Python string — single quotes, backslash and quote escaped.
/// Action names are ASCII identifiers, so this matches Python exactly.
pub fn py_repr(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// `repr()` of a Python `list[str]` (e.g. `sorted(extra)` in an error message).
pub fn py_repr_list(values: &[String]) -> String {
    let items: Vec<String> = values.iter().map(|v| py_repr(v)).collect();
    format!("[{}]", items.join(", "))
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Route error: an [`ApiError`] body plus optional response headers.
///
/// FastAPI's `HTTPException(status, detail, headers=...)` carries the
/// `WWW-Authenticate: Bearer` challenge on 401; [`ApiError`] alone cannot.
#[derive(Debug)]
pub struct RouteError {
    inner: ApiError,
    headers: Vec<(axum::http::HeaderName, axum::http::HeaderValue)>,
}

impl RouteError {
    pub fn new(inner: ApiError) -> Self {
        Self {
            inner,
            headers: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: &'static str, value: &'static str) -> Self {
        if let (Ok(name), Ok(value)) = (name.parse(), value.parse()) {
            self.headers.push((name, value));
        }
        self
    }

    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        if let Ok(value) = seconds.max(1).to_string().parse() {
            self.headers.push((axum::http::header::RETRY_AFTER, value));
        }
        self
    }

    pub fn status(&self) -> StatusCode {
        self.inner.status()
    }

    pub fn detail(&self) -> &str {
        self.inner.detail()
    }
}

impl From<ApiError> for RouteError {
    fn from(inner: ApiError) -> Self {
        Self::new(inner)
    }
}

impl IntoResponse for RouteError {
    fn into_response(self) -> Response {
        let mut response = self.inner.into_response();
        for (name, value) in self.headers {
            response.headers_mut().insert(name, value);
        }
        response
    }
}

/// 401 with the bearer challenge FastAPI attaches to `HTTPException`.
fn unauthorized_bearer(detail: &str) -> RouteError {
    RouteError::new(ApiError::unauthorized(detail)).with_header("www-authenticate", "Bearer")
}

/// Axum JSON rejections mapped onto FastAPI semantics: oversized bodies are
/// 413 ("request body too large"), every parse/shape failure is 422 (pydantic's
/// status). Same convention as `routes/worker.rs`.
pub fn map_json_rejection(err: axum::extract::rejection::JsonRejection) -> RouteError {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::payload_too_large("request body too large").into()
    } else {
        ApiError::unprocessable_entity(err.body_text()).into()
    }
}

/// Query/path rejections (bad UUID, bad enum, bad integer) are 422, like
/// pydantic's path/query validation failures.
pub fn map_path_rejection(err: impl std::fmt::Display) -> RouteError {
    ApiError::unprocessable_entity(err.to_string()).into()
}

/// Data-layer failures surface as a bare 500 (L-2): the sqlx detail can
/// quote user data, SQL text and constraint names, so it goes to the server
/// log only — the client just gets "internal error". Callers that owe the
/// client a specific status (vms.rs's Invalid/NotFound handling, tasks'
/// Conflict) map their DbError variant *before* this.
pub fn db_err(err: DbError) -> RouteError {
    tracing::warn!(error = %err, "database error");
    ApiError::internal("internal error").into()
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Everything the fleet routes need. Cheap to clone.
#[derive(Debug, Clone)]
pub struct FleetState {
    pub pool: sqlx::PgPool,
    pub config: Config,
    pub security: SecurityConfig,
    /// Task-completion / queue-availability wakes (`app/core/task_events.py`).
    /// Must be shared with `routes/worker.rs` so a task creation here wakes the
    /// worker long-poll there.
    pub events: Arc<TaskEvents>,
    /// Dashboard SSE bus (`app/core/events.py`).
    pub bus: Arc<EventBus>,
    /// Shared execution rate limiter: actions, commands, updates, bulk and
    /// browser runs all consume from this single object.
    pub rate_limiter: crate::services::rate_limit::ExecutionRateLimiter,
    /// Caps for `/api/events` SSE streams and task-wait long-polls.
    pub stream_limits: Arc<crate::services::stream_limits::StreamLimits>,
    /// How often live streams re-check their token and account (60 s in
    /// production; tests can shorten it).
    pub stream_recheck_interval: std::time::Duration,
    /// Shared graceful-shutdown signal for SSE streams and long-polls.
    pub shutdown: crate::services::shutdown::Shutdown,
}

impl FleetState {
    /// Build a state with its own event buses (single-router deployments).
    pub fn new(pool: sqlx::PgPool, config: Config) -> Self {
        Self::with_events(
            pool,
            config,
            TaskEvents::new(),
            Arc::new(EventBus::new_default()),
        )
    }

    /// Build a state around shared buses (the app assembly wires one
    /// [`TaskEvents`] into both the worker and the fleet routes).
    pub fn with_events(
        pool: sqlx::PgPool,
        config: Config,
        events: Arc<TaskEvents>,
        bus: Arc<EventBus>,
    ) -> Self {
        let security = SecurityConfig::new(
            &config.mfa_encryption_key,
            &config.jwt_secret,
            &config.secret_hash_key,
        );
        let rate_limiter = crate::services::rate_limit::ExecutionRateLimiter::new(
            config.rate_limit_vm_per_minute,
            config.rate_limit_global_per_minute,
        );
        Self {
            pool,
            config,
            security,
            events,
            bus,
            rate_limiter,
            stream_limits: Arc::new(crate::services::stream_limits::StreamLimits::new()),
            stream_recheck_interval: std::time::Duration::from_secs(
                crate::services::stream_limits::STREAM_RECHECK_SECONDS,
            ),
            shutdown: crate::services::shutdown::Shutdown::new(),
        }
    }
}

/// The merged `/api/vms` + `/api/tasks` + `/api/audit` + `/api/events` router
/// (prefixes included, so it can be merged as-is).
pub fn router(state: FleetState) -> Router {
    vms::router(state.clone())
        .merge(execution::router(state.clone()))
        .merge(browser::router(state.clone()))
        .merge(tasks::router(state.clone()))
        .merge(audit::router(state.clone()))
        .merge(events::router(state))
}

// ---------------------------------------------------------------------------
// Submodules — the authenticated caller + request enforcement
// ---------------------------------------------------------------------------

mod principal;

pub use principal::{
    accessible_vm_ids, authenticate, client_ip, consume_exec_rate, enforce_body_size, peer_addr,
    principal_can_access_vm, require_admin, require_operator, Peer,
};

// ---------------------------------------------------------------------------
// Shared wire shapes
// ---------------------------------------------------------------------------

/// Load a VM or answer FastAPI's 404 shape (`"VM not found"`).
pub async fn load_vm(state: &FleetState, vm_id: Uuid) -> Result<VM, RouteError> {
    crate::models::vm::get_by_id(&state.pool, vm_id)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("VM not found").into())
}

/// Datetime equality helper for tests: serialize through the wire format.
#[derive(Debug, Serialize)]
pub struct TimestampProbe {
    #[serde(with = "ts")]
    pub value: DateTime<Utc>,
    #[serde(with = "ts_opt")]
    pub optional: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use axum::body::Body;
    use axum::response::Response;
    use http_body_util::BodyExt;

    use crate::models::enums::UserRole;
    use crate::models::user::User;

    pub(crate) async fn body_json(response: Response) -> serde_json::Value {
        let bytes = Body::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    pub(crate) fn test_state() -> FleetState {
        let pool = crate::db::pool_options(1)
            .connect_lazy("postgres://huginn@localhost/huginn_test")
            .unwrap();
        FleetState::new(pool, Config::default())
    }

    pub(crate) fn sample_user(role: UserRole) -> User {
        User {
            id: Uuid::nil(),
            username: "alice".into(),
            email: None,
            password_hash: None,
            oidc_subject: None,
            ldap_dn: None,
            role,
            is_active: true,
            session_epoch: 0,
            credential_epoch: 0,
            last_login_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            totp_secret_enc: None,
            totp_enabled: false,
            totp_confirmed_at: None,
            totp_last_step: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use axum::body::Body;
    use axum::http::HeaderMap;
    use serde_json::json;

    #[test]
    fn timestamps_match_pydantic_serialization() {
        use chrono::TimeZone;
        let naive = Utc.with_ymd_and_hms(2024, 5, 1, 12, 34, 56).unwrap();
        assert_eq!(ts::format_ts(&naive), "2024-05-01T12:34:56Z");
        let with_micros = naive + chrono::Duration::microseconds(123456);
        assert_eq!(ts::format_ts(&with_micros), "2024-05-01T12:34:56.123456Z");
        let rounded = naive + chrono::Duration::microseconds(100000);
        assert_eq!(ts::format_ts(&rounded), "2024-05-01T12:34:56.100000Z");

        let probe = TimestampProbe {
            value: naive,
            optional: None,
        };
        assert_eq!(
            serde_json::to_value(&probe).unwrap(),
            json!({"value": "2024-05-01T12:34:56Z", "optional": null})
        );
    }

    #[test]
    fn python_repr_matches_for_identifiers() {
        assert_eq!(py_repr("restart_service"), "'restart_service'");
        assert_eq!(py_repr("o'brien"), "'o\\'brien'");
        assert_eq!(py_repr_list(&["a".into(), "b".into()]), "['a', 'b']");
        assert_eq!(py_repr_list(&[]), "[]");
    }

    #[tokio::test]
    async fn fleet_routes_challenge_unauthenticated_callers() {
        use tower::ServiceExt;
        let app = router(test_state());
        for uri in [
            "/api/vms",
            "/api/vms/00000000-0000-0000-0000-000000000001",
            "/api/tasks/00000000-0000-0000-0000-000000000001",
            "/api/tasks/00000000-0000-0000-0000-000000000001/wait",
            "/api/audit",
            "/api/audit/verify",
            "/api/events",
        ] {
            let request = axum::http::Request::builder()
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{uri} must require authentication"
            );
        }

        // The execution endpoints are reached through POST.
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/vms/00000000-0000-0000-0000-000000000001/actions")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn unauthenticated_requests_get_the_bearer_challenge() {
        let state = test_state();
        let headers = HeaderMap::new();
        let error = authenticate(&state, &headers, None).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(error.detail(), "authentication required");
        let response = error.into_response();
        assert_eq!(
            response.headers().get("www-authenticate").unwrap(),
            "Bearer"
        );
    }

    #[tokio::test]
    async fn mfa_scoped_tokens_are_not_api_tokens() {
        let state = test_state();
        let token = crate::security::jwt::create_mfa_challenge_token(
            &state.config.jwt_secret,
            &Uuid::new_v4().to_string(),
            crate::security::jwt::MFA_SCOPE,
            60,
            0,
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let error = authenticate(&state, &headers, None).await.unwrap_err();
        assert_eq!(error.detail(), "token not valid for API access");
    }

    #[tokio::test]
    async fn oversized_bodies_are_413_before_anything_else() {
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "70000".parse().unwrap());
        let error = enforce_body_size(&headers, 65_536).unwrap_err();
        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.detail(), "request body too large");
        assert!(enforce_body_size(&headers, 200_000).is_ok());
    }

    #[test]
    fn route_error_renders_the_fastapi_detail_shape() {
        let response = RouteError::from(ApiError::not_found("VM not found")).into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn db_err_never_leaks_the_sqlx_detail() {
        // L-2: the client gets a bare 500 "internal error"; the sqlx detail
        // goes to the server log only.
        let err = db_err(DbError::Conflict("secret constraint detail".into()));
        assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.detail(), "internal error");
        assert!(!err.detail().contains("secret"));
    }

    #[tokio::test]
    async fn route_error_body_is_the_fastapi_detail_shape() {
        let response = RouteError::from(ApiError::forbidden("admin role required")).into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "admin role required"})
        );
    }

    #[tokio::test]
    async fn admin_mcp_token_commands_but_cannot_administer_and_keeps_full_visibility() {
        use crate::models::enums::{ExecMode, VMState, WorkerArch};
        use crate::models::task;
        use crate::models::user::{self, UserNew};
        use crate::models::vm::{self, VmNew};
        use crate::models::ActorType;
        use crate::models::UserRole;
        use tower::ServiceExt;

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

        let state = FleetState::new(
            pool.clone(),
            Config {
                mcp_service_token: "test-service-token".into(),
                ..Config::default()
            },
        );
        let app = router(state.clone());
        let make_user = |name: &str, role: UserRole| UserNew {
            username: name.into(),
            password_hash: Some("test-hash".into()),
            role,
            is_active: true,
            ..UserNew::default()
        };
        let admin = user::create(&pool, make_user("admin", UserRole::Admin))
            .await
            .unwrap();
        let readonly = user::create(&pool, make_user("ro", UserRole::Readonly))
            .await
            .unwrap();
        for (user_id, plaintext) in [(admin.id, "test-secret"), (readonly.id, "test-readonly")] {
            crate::models::mcp_token::create(
                &pool,
                crate::models::mcp_token::McpTokenNew {
                    user_id,
                    token_hash: state.security.hash_secret(plaintext),
                    name: format!("token-{plaintext}"),
                    allowed_ip: None,
                    expires_in_days: 90,
                },
            )
            .await
            .unwrap();
        }

        let vm_a = vm::create(&pool, VmNew::new("vm-a", WorkerArch::Amd64))
            .await
            .unwrap();
        vm::approve(&pool, vm_a.id, None).await.unwrap().unwrap();
        let vm_b = vm::create(&pool, VmNew::new("vm-b", WorkerArch::Amd64))
            .await
            .unwrap();
        vm::approve(&pool, vm_b.id, None).await.unwrap().unwrap();

        let mk =
            |method: &str, uri: String, body: serde_json::Value, headers: &[(&str, String)]| {
                let mut builder = axum::http::Request::builder().method(method).uri(uri);
                for (name, value) in headers {
                    builder = builder.header(*name, value);
                }
                let body_text = if body.is_null() {
                    String::new()
                } else {
                    builder = builder.header("content-type", "application/json");
                    body.to_string()
                };
                builder.body(Body::from(body_text)).unwrap()
            };
        let mcp_headers = |plaintext: &str| {
            vec![
                ("x-mcp-service-token", "test-service-token".to_owned()),
                ("x-mcp-on-behalf-of", plaintext.to_owned()),
            ]
        };

        // Service token alone (no or empty on-behalf-of) is refused.
        for obo in [None, Some(String::new())] {
            let mut headers = vec![("x-mcp-service-token", "test-service-token".to_owned())];
            if let Some(obo) = obo {
                headers.push(("x-mcp-on-behalf-of", obo));
            }
            let response = app
                .clone()
                .oneshot(mk("GET", "/api/vms".into(), json!(null), &headers))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                body_json(response).await,
                json!({"detail": "a user MCP token is required"})
            );
        }

        // A read-only owner's MCP token stays read-only.
        let response = app
            .clone()
            .oneshot(mk(
                "POST",
                format!("/api/vms/{}/actions", vm_a.id),
                json!({"action": "status"}),
                &mcp_headers("test-readonly"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "operator privileges required"})
        );

        // An admin owner's MCP token keeps full VM visibility.
        let response = app
            .clone()
            .oneshot(mk(
                "GET",
                "/api/vms".into(),
                json!(null),
                &mcp_headers("test-secret"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await.as_array().unwrap().len(), 2);

        // Command via the same token: 202, attributed to the owning user.
        let response = app
            .clone()
            .oneshot(mk(
                "POST",
                format!("/api/vms/{}/actions", vm_b.id),
                json!({"action": "status"}),
                &mcp_headers("test-secret"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let task_id: uuid::Uuid = body_json(response).await["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let stored = task::get_by_id(&pool, task_id).await.unwrap().unwrap();
        assert_eq!(stored.created_by, admin.id.to_string());
        let (actor_type, actor_id): (ActorType, String) = sqlx::query_as(
            "SELECT actor_type, actor_id FROM audit_log \
             WHERE event_type = 'execute_action' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(actor_type, ActorType::Agent);
        assert_eq!(actor_id, admin.id.to_string());

        // Audit listing keeps the admin owner's full VM visibility.
        let mut audit =
            crate::models::audit::AuditNew::new(ActorType::System, "test", "vm_b_event");
        audit.vm_id = Some(vm_b.id);
        crate::routes::fleet::audit::record(&pool, audit)
            .await
            .unwrap();
        let response = app
            .clone()
            .oneshot(mk(
                "GET",
                "/api/audit".into(),
                json!(null),
                &mcp_headers("test-secret"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let events: Vec<String> = body_json(response)
            .await
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["event_type"].as_str().map(str::to_owned))
            .collect();
        assert!(events.contains(&"vm_b_event".to_owned()));

        // Every admin-only fleet mutation refuses the MCP token and changes
        // nothing.
        let cases: Vec<(&str, String, serde_json::Value)> = vec![
            (
                "PUT",
                format!("/api/vms/{}/tags", vm_a.id),
                json!({"tag_ids": []}),
            ),
            ("POST", format!("/api/vms/{}/approve", vm_a.id), json!(null)),
            (
                "PUT",
                format!("/api/vms/{}/exec-mode", vm_a.id),
                json!({"exec_mode": "unrestricted"}),
            ),
            (
                "PUT",
                format!("/api/vms/{}/browser-enabled", vm_a.id),
                json!({"enabled": true}),
            ),
            ("POST", format!("/api/vms/{}/revoke", vm_a.id), json!(null)),
            ("DELETE", format!("/api/vms/{}", vm_a.id), json!(null)),
            (
                "POST",
                format!("/api/vms/{}/browser-install", vm_a.id),
                json!(null),
            ),
            ("POST", "/api/browser-engine/check".into(), json!(null)),
            (
                "POST",
                "/api/browser-engine/approve".into(),
                json!({
                    "version": "v0.2.5",
                    "sha256_amd64": "a".repeat(64),
                    "sha256_arm64": "b".repeat(64)
                }),
            ),
            (
                "POST",
                "/api/browser-engine/dismiss".into(),
                json!({
                    "version": "v0.2.5",
                    "sha256_amd64": "a".repeat(64),
                    "sha256_arm64": "b".repeat(64)
                }),
            ),
            ("GET", "/api/audit/verify".into(), json!(null)),
        ];
        for (method, uri, body) in &cases {
            let response = app
                .clone()
                .oneshot(mk(
                    method,
                    uri.clone(),
                    body.clone(),
                    &mcp_headers("test-secret"),
                ))
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{method} {uri} must refuse an MCP principal"
            );
            assert_eq!(
                body_json(response).await,
                json!({"detail": "this operation requires a human session"}),
                "{method} {uri}"
            );
        }
        let unchanged = vm::get_by_id(&pool, vm_a.id)
            .await
            .unwrap()
            .expect("VM must still exist");
        assert_eq!(unchanged.state, VMState::Active);
        assert_eq!(unchanged.exec_mode, ExecMode::Whitelist);
        assert!(!unchanged.browser_enabled);
        let (task_count,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks WHERE vm_id = $1")
            .bind(vm_a.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(task_count, 0, "refused mutations must not queue tasks");

        drop(guard);
    }
}
