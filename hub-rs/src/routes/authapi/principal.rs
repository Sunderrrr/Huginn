//! The authenticated caller (`app/core/principal.py` + `app/api/deps.py`):
//! the [`Principal`] type and its RBAC checks, bearer/challenge/MCP token
//! resolution, and the request-authentication extractors.

use std::net::SocketAddr;

use axum::http::HeaderMap;
use uuid::Uuid;

use crate::error::ApiError;
use crate::models::enums::{ActorType, UserRole};
use crate::models::user::User;
use crate::security::jwt::MFA_SCOPES;
use crate::security::SecurityConfig;

use super::middleware::{client_ip, header_str};
use super::service::db_err;
use super::AuthState;

/// The authenticated principal acting on a request (a user or an agent).
#[derive(Debug, Clone)]
pub struct Principal {
    pub actor_type: ActorType,
    pub actor_id: String,
    pub role: UserRole,
    pub user: Option<User>,
}

impl Principal {
    /// A real user is behind this principal — either a direct human session or
    /// an MCP agent acting on behalf of a user (a per-user MCP token).
    fn has_identity(&self) -> bool {
        self.actor_type == ActorType::User || self.user.is_some()
    }

    /// True for an admin user session only; MCP principals are capped at
    /// operator, never admin.
    pub fn is_admin(&self) -> bool {
        self.actor_type == ActorType::User && self.role == UserRole::Admin
    }

    /// A direct human session (not an MCP agent).
    pub fn is_human(&self) -> bool {
        self.actor_type == ActorType::User
    }

    /// True for admin/operator users (MCP principals are capped at operator).
    pub fn is_operator(&self) -> bool {
        self.has_identity() && matches!(self.role, UserRole::Admin | UserRole::Operator)
    }

    /// Operator capability: run actions/commands, trigger updates, read audit.
    /// Granted to operators/admins (human or MCP within the cap), never to
    /// read-only users.
    pub fn can_execute(&self) -> bool {
        self.is_operator()
    }

    pub fn from_user(user: User) -> Self {
        Self {
            actor_type: ActorType::User,
            actor_id: user.id.to_string(),
            role: user.role,
            user: Some(user),
        }
    }

    /// The MCP façade for a per-user token: acts AS the owner with the audit
    /// actor `agent`, but authorization is capped at `operator`.
    pub fn agent(user: User) -> Self {
        let role = match user.role {
            UserRole::Admin => UserRole::Operator,
            role => role,
        };
        Self {
            actor_type: ActorType::Agent,
            actor_id: user.id.to_string(),
            role,
            user: Some(user),
        }
    }
}

/// The bearer credential of an `Authorization: Bearer <token>` header.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = header_str(headers, "authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

/// Authenticate the caller as a user (JWT) or the MCP agent (service token),
/// mirroring `deps.get_principal`.
pub async fn get_principal(
    state: &AuthState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<Principal, ApiError> {
    // MCP façade: timing-safe service-token check, then optional on-behalf-of user.
    if let Some(service_token) = header_str(headers, "x-mcp-service-token") {
        // Fail closed on an empty credential: `constant_time_equals("", "")`
        // is true, so an unset service token would authenticate an empty header.
        if state.config.mcp_service_token.is_empty() || service_token.is_empty() {
            return Err(ApiError::unauthorized("invalid service token"));
        }
        if !crate::security::constant_time_equals(service_token, &state.config.mcp_service_token) {
            return Err(ApiError::unauthorized("invalid service token"));
        }
        let Some(obo) = header_str(headers, "x-mcp-on-behalf-of").filter(|s| !s.trim().is_empty())
        else {
            return Err(ApiError::unauthorized("a user MCP token is required"));
        };
        let ip = client_ip(headers, &state.config, peer);
        let user =
            crate::services::mcp_tokens::resolve(&state.pool, &state.security, obo, ip.as_deref())
                .await
                .map_err(db_err)?;
        return match user {
            Some(user) => Ok(Principal::agent(user)),
            None => Err(ApiError::unauthorized("invalid MCP token")),
        };
    }

    let Some(token) = bearer_token(headers) else {
        return Err(ApiError::unauthorized("authentication required"));
    };
    let (user_id, payload) = decode_principal_token(&state.security, token)?;
    // Intermediate MFA challenge/setup tokens are NOT valid for the business API:
    // they may only be presented to the dedicated /api/auth/mfa endpoints.
    if scope_of(&payload).is_some_and(|s| MFA_SCOPES.contains(&s)) {
        return Err(ApiError::unauthorized("token not valid for API access"));
    }
    let user = load_active_user(state, user_id).await?;
    // The session epoch must still match: a logout, a password change or
    // an MFA reset bumps it and kills the tokens issued before (F-08).
    if !crate::security::session_is_current(&payload, user.session_epoch) {
        return Err(ApiError::unauthorized("session revoked"));
    }
    Ok(Principal::from_user(user))
}

/// Decode an access token for a business-API caller: returns the `sub` user id
/// and the full payload (so callers can inspect `scope`), or 401 "invalid token".
pub(crate) fn decode_principal_token(
    security: &SecurityConfig,
    token: &str,
) -> Result<(Uuid, serde_json::Value), ApiError> {
    let payload = decode_access(security, token)?;
    let user_id = sub_uuid(&payload)?;
    Ok((user_id, payload))
}

/// Decode an access token, mapping every token failure onto FastAPI's 401
/// "invalid token".
fn decode_access(security: &SecurityConfig, token: &str) -> Result<serde_json::Value, ApiError> {
    security
        .jwt()
        .decode_access_token(token)
        .map_err(|_| ApiError::unauthorized("invalid token"))
}

/// Decode an MFA challenge token requiring the exact scope; every failure maps
/// onto FastAPI's 401 "invalid challenge token".
fn decode_challenge(
    security: &SecurityConfig,
    token: &str,
    expected_scope: &str,
) -> Result<serde_json::Value, ApiError> {
    security
        .jwt()
        .decode_mfa_challenge_token(token, expected_scope)
        .map_err(|_| ApiError::unauthorized("invalid challenge token"))
}

/// The `sub` claim as a user id (401 "invalid token" when missing/malformed).
fn sub_uuid(payload: &serde_json::Value) -> Result<Uuid, ApiError> {
    payload
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| ApiError::unauthorized("invalid token"))
}

fn scope_of(payload: &serde_json::Value) -> Option<&str> {
    payload.get("scope").and_then(serde_json::Value::as_str)
}

async fn load_active_user(state: &AuthState, user_id: Uuid) -> Result<User, ApiError> {
    let user = crate::models::user::get_by_id(&state.pool, user_id)
        .await
        .map_err(db_err)?;
    match user {
        Some(user) if user.is_active => Ok(user),
        _ => Err(ApiError::unauthorized("user not found or inactive")),
    }
}

/// Human admin only (excludes MCP principals) — `deps.require_admin`.
pub fn require_admin(principal: &Principal) -> Result<(), ApiError> {
    if !principal.is_admin() {
        let detail = if principal.is_human() {
            "admin role required"
        } else {
            "this operation requires a human session"
        };
        return Err(ApiError::forbidden(detail));
    }
    Ok(())
}

/// Human session only (excludes MCP principals).
pub fn require_human(principal: &Principal) -> Result<(), ApiError> {
    if !principal.is_human() {
        return Err(ApiError::forbidden(
            "this operation requires a human session",
        ));
    }
    Ok(())
}

/// Reject an MCP principal on routes that only accept a human session. Service
/// token errors keep their 401 semantics.
pub(crate) async fn reject_mcp_principal(
    state: &AuthState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<(), ApiError> {
    if header_str(headers, "x-mcp-service-token").is_some() {
        let principal = get_principal(state, headers, peer).await?;
        require_human(&principal)?;
    }
    Ok(())
}

/// Admin, operator, or MCP operator; read-only users are rejected —
/// `deps.require_operator`.
pub fn require_operator(principal: &Principal) -> Result<(), ApiError> {
    if !principal.can_execute() {
        return Err(ApiError::forbidden("operator privileges required"));
    }
    Ok(())
}

/// Resolve the user behind an MFA challenge token (scope-checked) —
/// `mfa._challenge_user`.
#[allow(dead_code)]
pub(crate) async fn challenge_user(
    state: &AuthState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    expected_scope: &str,
) -> Result<User, ApiError> {
    let (user, _payload) = challenge_claims(state, headers, peer, expected_scope).await?;
    Ok(user)
}

/// Same as [`challenge_user`], also returning the verified JWT claims (so the
/// caller can consume the challenge `jti` once).
pub(crate) async fn challenge_claims(
    state: &AuthState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    expected_scope: &str,
) -> Result<(User, serde_json::Value), ApiError> {
    reject_mcp_principal(state, headers, peer).await?;
    let Some(token) = bearer_token(headers) else {
        return Err(ApiError::unauthorized("challenge token required"));
    };
    let payload = decode_challenge(&state.security, token, expected_scope)?;
    let user_id =
        sub_uuid(&payload).map_err(|_| ApiError::unauthorized("invalid challenge token"))?;
    let user = crate::models::user::get_by_id(&state.pool, user_id)
        .await
        .map_err(db_err)?;
    match user {
        Some(user) if user.is_active => {
            if !crate::security::session_is_current(&payload, user.session_epoch) {
                return Err(ApiError::unauthorized("invalid challenge token"));
            }
            Ok((user, payload))
        }
        _ => Err(ApiError::unauthorized("user not found or inactive")),
    }
}

/// Authenticate an enrollment caller — `mfa.enrolling_actor`. Accepts a normal
/// access token (logged-in user managing their own factors) and, only when
/// `allow_setup`, an `mfa_setup` challenge token (admin completing forced
/// first-time setup). The `mfa` verify scope is never accepted. Returns
/// `(user, is_setup)`.
pub(crate) async fn enrolling_actor(
    state: &AuthState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    allow_setup: bool,
) -> Result<(User, bool), ApiError> {
    reject_mcp_principal(state, headers, peer).await?;
    let Some(token) = bearer_token(headers) else {
        return Err(ApiError::unauthorized("authentication required"));
    };
    let (user_id, payload) = decode_principal_token(&state.security, token)?;
    let scope = scope_of(&payload);
    if scope == Some(crate::security::jwt::MFA_SCOPE) {
        return Err(ApiError::unauthorized("token not valid for enrollment"));
    }
    let is_setup = scope == Some(crate::security::jwt::MFA_SETUP_SCOPE);
    if is_setup && !allow_setup {
        return Err(ApiError::unauthorized("setup token not valid here"));
    }
    let user = load_active_user(state, user_id).await?;
    if !crate::security::session_is_current(&payload, user.session_epoch) {
        return Err(ApiError::unauthorized("session revoked"));
    }
    Ok((user, is_setup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::authapi::support;
    use crate::security::jwt::MFA_SCOPE;
    use crate::services::mcp_tokens::ip_allowed;
    use serde_json::json;

    // ---- Principal / RBAC (mirrors core/principal.py) ----------------------

    #[test]
    fn principal_rbac_matrix() {
        let admin = Principal::from_user(support::sample_user(UserRole::Admin));
        assert!(admin.is_admin());
        assert!(admin.is_operator());
        assert!(admin.can_execute());

        let operator = Principal::from_user(support::sample_user(UserRole::Operator));
        assert!(!operator.is_admin());
        assert!(operator.is_operator());
        assert!(operator.can_execute());

        let readonly = Principal::from_user(support::sample_user(UserRole::Readonly));
        assert!(!readonly.is_admin());
        assert!(!readonly.is_operator());
        assert!(!readonly.can_execute());

        // On-behalf-of agent: never exceeds the owner's real role; an admin
        // owner is capped at operator and is never admin.
        let obo_readonly = Principal::agent(support::sample_user(UserRole::Readonly));
        assert!(!obo_readonly.is_admin());
        assert!(!obo_readonly.is_operator());
        assert!(!obo_readonly.can_execute());
        let obo_operator = Principal::agent(support::sample_user(UserRole::Operator));
        assert!(!obo_operator.is_admin());
        assert!(obo_operator.is_operator() && obo_operator.can_execute());
        let obo_admin = Principal::agent(support::sample_user(UserRole::Admin));
        assert!(!obo_admin.is_admin(), "MCP principal is never admin");
        assert!(obo_admin.is_operator() && obo_admin.can_execute());
        assert_eq!(obo_admin.role, UserRole::Operator);
        assert!(!obo_admin.is_human());
    }

    #[test]
    fn require_admin_rejects_operator_with_403() {
        let operator = Principal::from_user(support::sample_user(UserRole::Operator));
        let err = require_admin(&operator).unwrap_err();
        assert_eq!(err.status(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(err.detail(), "admin role required");

        let admin = Principal::from_user(support::sample_user(UserRole::Admin));
        assert!(require_admin(&admin).is_ok());
    }

    #[test]
    fn require_operator_grants_agents_and_rejects_readonly() {
        let readonly = Principal::from_user(support::sample_user(UserRole::Readonly));
        let err = require_operator(&readonly).unwrap_err();
        assert_eq!(err.status(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(err.detail(), "operator privileges required");

        let operator = Principal::from_user(support::sample_user(UserRole::Operator));
        assert!(require_operator(&operator).is_ok());
        let mcp_operator = Principal::agent(support::sample_user(UserRole::Operator));
        assert!(require_operator(&mcp_operator).is_ok());
        let mcp_readonly = Principal::agent(support::sample_user(UserRole::Readonly));
        assert!(require_operator(&mcp_readonly).is_err());
    }

    #[tokio::test]
    async fn an_empty_service_token_never_authenticates() {
        let mut state = support::test_state();
        state.config.mcp_service_token = String::new();

        let mut headers = HeaderMap::new();
        headers.insert("x-mcp-service-token", "".parse().unwrap());
        let result = get_principal(&state, &headers, None).await;
        assert!(
            result.is_err(),
            "empty header with empty configured token must be rejected"
        );
        let err = result.unwrap_err();
        assert_eq!(err.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.detail(), "invalid service token");

        // An empty header is refused even when the configured token is set.
        state.config.mcp_service_token = "s3rvice-token".to_owned();
        let result = get_principal(&state, &headers, None).await;
        assert!(
            result.is_err(),
            "empty presented service token must be rejected"
        );
        let err = result.unwrap_err();
        assert_eq!(err.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.detail(), "invalid service token");
    }

    // ---- token handling ---------------------------------------------------

    #[tokio::test]
    async fn mfa_scoped_tokens_are_rejected_for_the_api() {
        let state = support::test_state();
        let sub = Uuid::new_v4().to_string();
        let challenge = state
            .security
            .jwt()
            .create_mfa_challenge_token(&sub, MFA_SCOPE, 5, 0)
            .unwrap();
        // The token itself decodes fine — `get_principal` rejects its scope.
        let (_, payload) = decode_principal_token(&state.security, &challenge).unwrap();
        assert!(MFA_SCOPES.contains(&scope_of(&payload).unwrap()));
    }

    #[tokio::test]
    async fn expired_tokens_map_to_401_invalid_token() {
        let state = support::test_state();
        let sub = Uuid::new_v4().to_string();
        let expired = state
            .security
            .jwt()
            .create_access_token_at(&sub, "admin", -5, 0, 1_700_000_000)
            .unwrap();
        let err = decode_principal_token(&state.security, &expired).unwrap_err();
        assert_eq!(err.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(err.detail(), "invalid token");
    }

    #[tokio::test]
    async fn challenge_tokens_map_to_invalid_challenge_token() {
        let state = support::test_state();
        let sub = Uuid::new_v4().to_string();
        let challenge = state
            .security
            .jwt()
            .create_mfa_challenge_token(&sub, crate::security::jwt::MFA_SETUP_SCOPE, 5, 0)
            .unwrap();
        let err = decode_challenge(&state.security, &challenge, MFA_SCOPE).unwrap_err();
        assert_eq!(err.detail(), "invalid challenge token");
        assert!(decode_challenge(&state.security, "garbage", MFA_SCOPE).is_err());
    }

    #[test]
    fn missing_or_malformed_sub_is_invalid_token() {
        assert_eq!(
            sub_uuid(&json!({"sub": 42})).unwrap_err().detail(),
            "invalid token"
        );
        assert_eq!(
            sub_uuid(&json!({"sub": "not-a-uuid"}))
                .unwrap_err()
                .detail(),
            "invalid token"
        );
    }

    #[test]
    fn mcp_ip_allow_list_matches_ip_and_cidr() {
        // No rule → always allowed.
        assert!(ip_allowed(Some("1.2.3.4"), None));
        assert!(ip_allowed(None, None));
        // Rule with no/invalid client IP → denied.
        assert!(!ip_allowed(None, Some("10.0.0.0/8")));
        assert!(!ip_allowed(Some("not-an-ip"), Some("10.0.0.0/8")));
        // Bare IP rule behaves as /32 (Python normalizes, matching is identical).
        assert!(ip_allowed(Some("192.0.2.5"), Some("192.0.2.5")));
        assert!(!ip_allowed(Some("192.0.2.6"), Some("192.0.2.5")));
        // CIDR rules.
        assert!(ip_allowed(Some("10.1.2.3"), Some("10.0.0.0/8")));
        assert!(!ip_allowed(Some("11.0.0.1"), Some("10.0.0.0/8")));
        assert!(ip_allowed(Some("2001:db8::1"), Some("2001:db8::/32")));
        assert!(!ip_allowed(Some("2001:db9::1"), Some("2001:db8::/32")));
        assert!(!ip_allowed(Some("1.2.3.4"), Some("garbage")));
    }
}
