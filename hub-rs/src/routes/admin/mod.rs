//! Administration CRUD API — port of the hub's admin routes
//! (`hub/app/api/routes/{settings,mcp,tags,schedules,custom_actions,enrollment}.py`).
//!
//! | route                                    | Python handler            |
//! |------------------------------------------|---------------------------|
//! | `GET/PUT /api/settings`                  | `settings.py`             |
//! | `GET/POST /api/mcp/tokens`               | `mcp.py`                  |
//! | `PATCH/DELETE /api/mcp/tokens/{id}`      | `mcp.py`                  |
//! | `GET /api/mcp/whoami`                    | `mcp.py:whoami`           |
//! | `GET/POST /api/tags`, `PUT/DELETE …/{id}`| `tags.py`                 |
//! | `GET/POST /api/schedules`, `PUT/DELETE …/{id}` | `schedules.py`    |
//! | `GET/POST /api/actions`, `PATCH/DELETE …/{id}` | `custom_actions.py` |
//! | `GET/POST /api/enrollment-tokens`, `DELETE …/{id}` | `enrollment.py` |
//!
//! The handlers mirror the FastAPI surface exactly: the same status codes and
//! `{"detail": ...}` error shapes, the same request validation (pydantic field
//! bounds, cross-field checks), the same response models (secrets are never
//! listed — a plaintext token is returned exactly once, at creation), and the
//! same audit events through the tamper-evident audit chain.
//!
//! Two behaviors are worth calling out because they are easy to lose in a port:
//!
//! * **Authentication comes before body validation** — FastAPI solves
//!   dependencies (`get_principal` / `require_admin` / …) before it validates
//!   the request body, so an unauthenticated caller sees 401 even when the body
//!   is malformed. Only the global body-size cap (`app/main.py` middleware) runs
//!   earlier.
//! * **`GET /api/settings` is truncated for non-admins**: only the fleet fields
//!   (`target_worker_version`, `target_release_repo`, `allowed_release_domains`,
//!   `auto_update_enabled`, `updated_at`) are visible; SSO/LDAP/notification
//!   config (and every secret) stays admin-only.
//!
//! Data access goes through [`AdminStore`]; [`PgStore`] is the sqlx-backed
//! implementation used in production and `testing::MockStore` the in-memory one
//! used by the tests.
use std::net::SocketAddr;

use axum::extract::{rejection::JsonRejection, ConnectInfo, DefaultBodyLimit, Extension};
use axum::http::{HeaderMap, StatusCode};
use axum::{Json, Router};
use uuid::Uuid;

use crate::config::Config;
use crate::models::audit::AuditNew;

use self::schemas::{Caller, Principal};

pub mod backups;
pub mod custom_actions;
pub mod enrollment;
pub mod mcp_tokens;
pub mod schedules;
pub mod settings;
pub mod tags;

// ---------------------------------------------------------------------------
// Submodules — plumbing split by function
// ---------------------------------------------------------------------------

mod schemas;
mod store;

#[cfg(test)]
pub(crate) mod testing;

pub use schemas::RouteError;
pub use store::AdminState;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// The `/api/settings` + `/api/mcp` + `/api/tags` + `/api/schedules` +
/// `/api/actions` + `/api/enrollment-tokens` router (prefixes included, so it
/// can be merged as-is).
pub fn router(state: AdminState) -> Router {
    // Same hard global request-body cap as `app/main.py`'s middleware.
    let global_cap = state.global_body_cap();
    Router::new()
        .merge(settings::routes())
        .merge(backups::routes())
        .merge(mcp_tokens::routes())
        .merge(tags::routes())
        .merge(schedules::routes())
        .merge(custom_actions::routes())
        .merge(enrollment::routes())
        .layer(DefaultBodyLimit::max(global_cap))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Request pipeline helpers (app/api/deps.py + app/main.py)
// ---------------------------------------------------------------------------

/// Header lookup, case-insensitive (HeaderMap already is).
pub fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Peer address from axum's `ConnectInfo` extension (absent in unit tests).
pub fn peer_addr(peer: Option<Extension<ConnectInfo<SocketAddr>>>) -> Option<SocketAddr> {
    peer.map(|Extension(ConnectInfo(addr))| addr)
}

/// Python `repr()` of a string — the `!r` formatting used in the hub's error
/// messages (e.g. `f"unknown action: {name!r}"`).
pub fn py_repr(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(value.len() + 2);
    out.push(quote);
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Best-effort real client IP (`deps.client_ip`): the LAST hop of
/// `X-Forwarded-For` when `trust_forwarded_for` is explicitly set (the entry
/// the trusted proxy appended — see the bundled Caddyfile's `header_up`),
/// otherwise the peer address (H-1: the client-controlled entries to the
/// left are never believed). Delegates to the single shared implementation
/// in [`crate::routes::authapi::client_ip`].
pub fn client_ip(headers: &HeaderMap, config: &Config, peer: Option<SocketAddr>) -> Option<String> {
    crate::routes::authapi::client_ip(headers, config, peer)
}

/// `app/main.py`'s global body cap, checked before authentication exactly like
/// the middleware (Content-Length first, then the actual body size).
pub fn enforce_body_size(headers: &HeaderMap, cap: usize) -> Result<(), RouteError> {
    if let Some(cl) = header_str(headers, "content-length") {
        if let Ok(len) = cl.trim().parse::<usize>() {
            if len > cap {
                return Err(RouteError::payload_too_large("request body too large"));
            }
        }
    }
    Ok(())
}

/// Axum JSON rejections mapped onto FastAPI semantics: oversized bodies are 413
/// ("request body too large"), every parse/shape failure is 422 (pydantic's
/// status).
pub fn json_body<T: serde::de::DeserializeOwned>(
    body: Result<Json<T>, JsonRejection>,
) -> Result<T, RouteError> {
    match body {
        Ok(Json(value)) => Ok(value),
        Err(err) if err.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            Err(RouteError::payload_too_large("request body too large"))
        }
        Err(err) => Err(RouteError::unprocessable_entity(err.body_text())),
    }
}

/// Authenticate the caller as a user (JWT bearer) or the MCP agent (service
/// token) — `deps.get_principal`.
pub async fn authenticate(
    state: &AdminState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<Caller, RouteError> {
    let source_ip = client_ip(headers, &state.config, peer);
    let principal = principal_of(state, headers, source_ip.as_deref()).await?;
    Ok(Caller {
        principal,
        source_ip,
    })
}

async fn principal_of(
    state: &AdminState,
    headers: &HeaderMap,
    client_ip: Option<&str>,
) -> Result<Principal, RouteError> {
    // MCP façade: timing-safe service-token check, then optional on-behalf-of.
    if let Some(service_token) = header_str(headers, "x-mcp-service-token") {
        // Fail closed on an empty credential: `constant_time_equals("", "")`
        // is true, so an unset service token would authenticate an empty header.
        if state.config.mcp_service_token.is_empty() || service_token.is_empty() {
            return Err(RouteError::unauthorized("invalid service token"));
        }
        if !crate::security::constant_time_equals(service_token, &state.config.mcp_service_token) {
            return Err(RouteError::unauthorized("invalid service token"));
        }
        let Some(presented) =
            header_str(headers, "x-mcp-on-behalf-of").filter(|s| !s.trim().is_empty())
        else {
            return Err(RouteError::unauthorized("a user MCP token is required"));
        };
        let user = mcp_tokens::resolve(state, presented, client_ip).await?;
        let Some(user) = user else {
            return Err(RouteError::unauthorized("invalid MCP token"));
        };
        return Ok(Principal::agent(&user));
    }

    let Some(authorization) = header_str(headers, "authorization") else {
        return Err(RouteError::unauthorized_bearer("authentication required"));
    };
    let mut parts = authorization.splitn(2, ' ');
    let scheme = parts.next().unwrap_or_default();
    let Some(token) = parts.next().map(str::trim).filter(|t| !t.is_empty()) else {
        return Err(RouteError::unauthorized_bearer("authentication required"));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(RouteError::unauthorized_bearer("authentication required"));
    }

    let payload = crate::security::decode_access_token(&state.security.jwt_secret, token)
        .map_err(|_| RouteError::unauthorized("invalid token"))?;
    let Some(sub) = payload.get("sub").and_then(|v| v.as_str()) else {
        return Err(RouteError::unauthorized("invalid token"));
    };
    let Ok(user_id) = Uuid::parse_str(sub) else {
        return Err(RouteError::unauthorized("invalid token"));
    };
    // Intermediate MFA challenge/setup tokens are not valid for the business
    // API: they may only be presented to `/api/auth/mfa`.
    if let Some(scope) = payload.get("scope").and_then(|v| v.as_str()) {
        if crate::security::MFA_SCOPES.contains(&scope) {
            return Err(RouteError::unauthorized("token not valid for API access"));
        }
    }
    let user = state
        .store
        .get_user(user_id)
        .await
        .map_err(RouteError::from)?;
    let Some(user) = user.filter(|u| u.is_active) else {
        return Err(RouteError::unauthorized("user not found or inactive"));
    };
    // The session epoch must still match: a logout, a password change or
    // an MFA reset bumps it and kills the tokens issued before (F-08).
    if !crate::security::session_is_current(&payload, user.session_epoch) {
        return Err(RouteError::unauthorized("session revoked"));
    }
    Ok(Principal::from_user(&user))
}

/// Build an audit entry for the authenticated caller.
pub fn audit_entry(caller: &Caller, event_type: &str, detail: serde_json::Value) -> AuditNew {
    let mut entry = AuditNew::new(
        caller.principal.actor_type,
        caller.principal.actor_id.clone(),
        event_type,
    );
    entry.detail = detail;
    entry.source_ip = caller.source_ip.clone();
    entry
}

/// `audit.record(...)` — append one tamper-evident audit entry.
pub async fn audit_record(
    state: &AdminState,
    caller: &Caller,
    event_type: &str,
    detail: serde_json::Value,
) -> Result<(), RouteError> {
    state
        .store
        .record_audit(audit_entry(caller, event_type, detail))
        .await
        .map_err(Into::into)
}

/// Parse a path id the way FastAPI parses `uuid.UUID` path params.
pub fn path_uuid(raw: &str, what: &str) -> Result<Uuid, RouteError> {
    raw.parse::<Uuid>()
        .map_err(|_| RouteError::unprocessable_entity(format!("{what} must be a valid UUID")))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::testing::*;
    use super::*;

    #[tokio::test]
    async fn unauthenticated_requests_get_401_before_anything_else() {
        let store = Arc::new(MockStore::default());
        let app = router(test_state(store));
        let response = tower::ServiceExt::oneshot(
            app,
            json_request("GET", "/api/settings", serde_json::Value::Null),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(response).await,
            serde_json::json!({"detail": "authentication required"})
        );
    }

    #[tokio::test]
    async fn invalid_service_token_is_rejected() {
        let store = Arc::new(MockStore::default());
        let app = router(test_state(store));
        let request = json_request_with(
            "GET",
            "/api/mcp/whoami",
            serde_json::Value::Null,
            &[("x-mcp-service-token", "wrong".to_owned())],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(response).await,
            serde_json::json!({"detail": "invalid service token"})
        );
    }

    /// An empty configured or presented service token must never authenticate.
    #[tokio::test]
    async fn an_empty_service_token_never_authenticates() {
        let store = Arc::new(MockStore::default());
        let mut state = test_state(store);
        state.config.mcp_service_token = String::new();

        let app = router(state.clone());
        let request = json_request_with(
            "GET",
            "/api/mcp/whoami",
            serde_json::Value::Null,
            &[("x-mcp-service-token", String::new())],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(response).await,
            serde_json::json!({"detail": "invalid service token"})
        );

        // An empty header is refused even when the configured token is set.
        state.config.mcp_service_token = "mcp-service-token".to_owned();
        let app = router(state);
        let request = json_request_with(
            "GET",
            "/api/mcp/whoami",
            serde_json::Value::Null,
            &[("x-mcp-service-token", String::new())],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(response).await,
            serde_json::json!({"detail": "invalid service token"})
        );
    }

    #[tokio::test]
    async fn admin_mcp_token_is_refused_on_every_admin_mutation_and_changes_nothing() {
        use crate::models::UserRole;

        let store = Arc::new(MockStore::default());
        let state = test_state(store.clone());
        seed_settings(&store);
        let admin = seed_user(&store, make_user("admin", UserRole::Admin));
        let (existing_token, plaintext) =
            seed_mcp_token(&state, &store, admin.id, "cli", None).await;
        let tag = state.store.create_tag("prod", "#46d39a").await.unwrap();
        let headers = [
            (
                "x-mcp-service-token",
                state.config.mcp_service_token.clone(),
            ),
            ("x-mcp-on-behalf-of", plaintext),
        ];

        let unknown = Uuid::new_v4();
        let cases: Vec<(&str, String, serde_json::Value)> = vec![
            (
                "PUT",
                "/api/settings".into(),
                serde_json::json!({"require_admin_mfa": false}),
            ),
            (
                "POST",
                "/api/mcp/tokens".into(),
                serde_json::json!({"name": "new-token"}),
            ),
            (
                "PATCH",
                format!("/api/mcp/tokens/{}", existing_token.id),
                serde_json::json!({"allowed_ip": "10.0.0.0/8"}),
            ),
            (
                "DELETE",
                format!("/api/mcp/tokens/{}", existing_token.id),
                serde_json::Value::Null,
            ),
            (
                "POST",
                "/api/tags".into(),
                serde_json::json!({"name": "new-tag", "color": "#112233"}),
            ),
            (
                "PUT",
                format!("/api/tags/{}", tag.id),
                serde_json::json!({"name": "renamed"}),
            ),
            (
                "DELETE",
                format!("/api/tags/{}", tag.id),
                serde_json::Value::Null,
            ),
            (
                "POST",
                "/api/schedules".into(),
                serde_json::json!({
                    "name": "nightly",
                    "target_kind": "all_active",
                    "task_kind": "action",
                    "action_name": "status",
                    "cron_expression": "0 3 * * *"
                }),
            ),
            (
                "PUT",
                format!("/api/schedules/{unknown}"),
                serde_json::json!({"name": "renamed"}),
            ),
            (
                "DELETE",
                format!("/api/schedules/{unknown}"),
                serde_json::Value::Null,
            ),
            (
                "POST",
                "/api/actions".into(),
                serde_json::json!({
                    "name": "my-action",
                    "commands": ["echo hi"],
                    "tag_ids": [tag.id.to_string()]
                }),
            ),
            (
                "PATCH",
                format!("/api/actions/{unknown}"),
                serde_json::json!({"enabled": false}),
            ),
            (
                "DELETE",
                format!("/api/actions/{unknown}"),
                serde_json::Value::Null,
            ),
            (
                "POST",
                "/api/enrollment-tokens".into(),
                serde_json::json!({"label": "new"}),
            ),
            (
                "DELETE",
                format!("/api/enrollment-tokens/{unknown}"),
                serde_json::Value::Null,
            ),
            ("POST", "/api/backups".into(), serde_json::Value::Null),
            (
                "DELETE",
                "/api/backups/huginn-db-20260101T031500Z.sql.gz".into(),
                serde_json::Value::Null,
            ),
        ];
        for (method, uri, body) in &cases {
            let app = router(state.clone());
            let request = json_request_with(method, uri, body.clone(), &headers);
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{method} {uri} must refuse an admin MCP token"
            );
            assert_eq!(
                body_json(response).await,
                serde_json::json!({"detail": "this operation requires a human session"}),
                "{method} {uri}"
            );
        }

        let db = store.db.lock().unwrap();
        assert!(db.settings.as_ref().unwrap().require_admin_mfa);
        assert_eq!(db.mcp_tokens.len(), 1);
        let stored = db.mcp_tokens.get(&existing_token.id).unwrap();
        assert_eq!(stored.allowed_ip, None);
        assert!(stored.revoked_at.is_none());
        assert_eq!(db.tags.len(), 1);
        assert_eq!(db.tags.get(&tag.id).unwrap().name, "prod");
        assert!(db.schedules.is_empty());
        assert!(db.actions.is_empty());
        assert!(db.enrollment_tokens.is_empty());
    }

    #[tokio::test]
    async fn admin_only_reads_refuse_an_mcp_token_but_own_reads_stay_allowed() {
        use crate::models::UserRole;
        let store = Arc::new(MockStore::default());
        let state = test_state(store.clone());
        seed_settings(&store);
        let admin = seed_user(&store, make_user("admin", UserRole::Admin));
        let (_token, plaintext) = seed_mcp_token(&state, &store, admin.id, "cli", None).await;
        let headers = [
            (
                "x-mcp-service-token",
                state.config.mcp_service_token.clone(),
            ),
            ("x-mcp-on-behalf-of", plaintext),
        ];

        for uri in ["/api/enrollment-tokens", "/api/schedules", "/api/backups"] {
            let app = router(state.clone());
            let request = json_request_with("GET", uri, serde_json::Value::Null, &headers);
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(
                body_json(response).await,
                serde_json::json!({"detail": "this operation requires a human session"}),
                "{uri}"
            );
        }

        for uri in [
            "/api/mcp/tokens",
            "/api/mcp/whoami",
            "/api/tags",
            "/api/actions",
        ] {
            let app = router(state.clone());
            let request = json_request_with("GET", uri, serde_json::Value::Null, &headers);
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
        }
    }
}
