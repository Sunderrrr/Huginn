//! The authenticated caller (`app/api/deps.py` + `app/core/principal.py`):
//! [`Principal`] and its RBAC checks, bearer/MCP token resolution, the
//! request-enforcement helpers and the execution throttle.

use axum::http::HeaderMap;
use uuid::Uuid;

use crate::config::Config;
use crate::db::DbError;
use crate::error::ApiError;
use crate::models::mcp_token::RateProfile;
use crate::models::user::{self, User};
use crate::models::{ActorType, UserRole};
use crate::security::constant_time_equals;
use crate::security::jwt::{decode_access_token, MFA_SCOPES};
use crate::services::rate_limit::CounterKind;

use super::{db_err, unauthorized_bearer, FleetState, RouteError};

// ---------------------------------------------------------------------------
// Principal + RBAC (app/api/deps.py, app/core/principal.py)
// ---------------------------------------------------------------------------

/// The authenticated principal acting on a request (a user or an agent).
#[derive(Debug, Clone)]
pub struct Principal {
    pub actor_type: ActorType,
    pub actor_id: String,
    pub role: UserRole,
    pub user: Option<User>,
    /// MCP token id when the caller authenticated with a per-user token.
    pub token_id: Option<Uuid>,
    pub rate_profile: RateProfile,
}

impl Principal {
    pub fn from_user(user: User) -> Self {
        Self {
            actor_type: ActorType::User,
            actor_id: user.id.to_string(),
            role: user.role,
            user: Some(user),
            token_id: None,
            rate_profile: RateProfile::Human,
        }
    }

    /// The MCP façade for a per-user MCP token. It acts AS the owner: `actor_type`
    /// stays `agent` so the audit shows "mcp", `actor_id` is the user's id, and
    /// authorization uses the owner's role capped at `operator`.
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
            token_id: None,
            rate_profile: RateProfile::Agent,
        }
    }

    /// MCP principal carrying the resolved token identity and its profile.
    pub fn agent_with_token(user: User, token_id: Uuid, rate_profile: RateProfile) -> Self {
        let mut principal = Self::agent(user);
        principal.token_id = Some(token_id);
        principal.rate_profile = rate_profile;
        principal
    }

    /// Rate bucket key: the MCP token when present, otherwise the user.
    pub fn rate_key(&self) -> String {
        match self.token_id {
            Some(token_id) => format!("token:{token_id}"),
            None => format!("user:{}", self.actor_id),
        }
    }

    /// A real user is behind this principal — a direct human session or an MCP
    /// agent acting on behalf of a user.
    pub fn has_identity(&self) -> bool {
        self.actor_type == ActorType::User || self.user.is_some()
    }

    /// Human admin only: an MCP principal is never admin, whatever its owner.
    pub fn is_admin(&self) -> bool {
        self.actor_type == ActorType::User && self.role == UserRole::Admin
    }

    /// Admin/operator users (an MCP principal is capped at operator).
    pub fn is_operator(&self) -> bool {
        self.has_identity() && matches!(self.role, UserRole::Admin | UserRole::Operator)
    }

    /// Operator capability: run actions/commands, trigger updates, read audit.
    /// Granted to operators/admins (human or MCP within the cap), never to
    /// read-only users, even via MCP.
    pub fn can_execute(&self) -> bool {
        self.is_operator()
    }

    /// Full fleet visibility follows the real owner's role: an admin's MCP
    /// token still sees every VM even though it cannot administer.
    pub fn can_view_all_vms(&self) -> bool {
        self.user.as_ref().is_some_and(|user| user.role.is_admin())
    }
}

/// Best-effort real client IP (`deps.client_ip`): behind the bundled reverse
/// proxy the peer address is the proxy's, so the LAST hop of a trusted
/// `X-Forwarded-For` is used — the entry the proxy appended (the bundled
/// Caddyfile overwrites the header), never the client-controlled entries to
/// its left (H-1). The header is only honoured when explicitly trusted, since
/// clients could otherwise spoof it. Delegates to the single shared
/// implementation in [`crate::routes::authapi::client_ip`].
pub fn client_ip(
    headers: &HeaderMap,
    config: &Config,
    peer: Option<std::net::SocketAddr>,
) -> Option<String> {
    crate::routes::authapi::client_ip(headers, config, peer)
}

/// The peer address as axum's `ConnectInfo` layer provides it (absent when no
/// such layer is applied).
pub type Peer = Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>;

/// Unwrap the [`Peer`] extractor argument.
pub fn peer_addr(peer: Peer) -> Option<std::net::SocketAddr> {
    peer.map(|axum::extract::Extension(axum::extract::ConnectInfo(addr))| addr)
}

/// `deps.enforce_body_size` — reject oversized request bodies early.
pub fn enforce_body_size(headers: &HeaderMap, max_body_bytes: usize) -> Result<(), RouteError> {
    if let Some(len) = header_str(headers, "content-length") {
        if let Ok(len) = len.trim().parse::<usize>() {
            if len > max_body_bytes {
                return Err(ApiError::payload_too_large("request body too large").into());
            }
        }
    }
    Ok(())
}

pub fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// `Bearer <token>` from the Authorization header (scheme is case-insensitive).
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = header_str(headers, "authorization")?;
    let (scheme, param) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !param.trim().is_empty() {
        Some(param.trim())
    } else {
        None
    }
}

/// `deps.get_principal` — authenticate as a user (JWT) or the MCP agent
/// (service token, optionally on behalf of a user).
pub async fn authenticate(
    state: &FleetState,
    headers: &HeaderMap,
    ip: Option<&str>,
) -> Result<Principal, RouteError> {
    // MCP façade: timing-safe service-token check, then optional on-behalf-of.
    if let Some(presented) = header_str(headers, "x-mcp-service-token") {
        // Fail closed on an empty credential: `constant_time_equals("", "")`
        // is true, so an unset service token would otherwise authenticate an
        // empty header as the (fleet-wide) automation agent.
        let configured = state.config.mcp_service_token.as_str();
        if configured.is_empty() || presented.is_empty() {
            return Err(ApiError::unauthorized("invalid service token").into());
        }
        if !constant_time_equals(presented, configured) {
            return Err(ApiError::unauthorized("invalid service token").into());
        }
        let Some(obo) = header_str(headers, "x-mcp-on-behalf-of").filter(|s| !s.trim().is_empty())
        else {
            return Err(ApiError::unauthorized("a user MCP token is required").into());
        };
        let resolved =
            crate::services::mcp_tokens::resolve_token(&state.pool, &state.security, obo, ip)
                .await
                .map_err(db_err)?;
        return match resolved {
            Some(resolved) => Ok(Principal::agent_with_token(
                resolved.user,
                resolved.token_id,
                resolved.rate_profile,
            )),
            None => Err(ApiError::unauthorized("invalid MCP token").into()),
        };
    }

    let Some(token) = bearer_token(headers) else {
        return Err(unauthorized_bearer("authentication required"));
    };
    let payload = decode_access_token(&state.config.jwt_secret, token)
        .map_err(|_| ApiError::unauthorized("invalid token"))?;
    let user_id = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .and_then(|v| v.parse::<Uuid>().ok())
        .ok_or_else(|| ApiError::unauthorized("invalid token"))?;

    // Intermediate MFA challenge/setup tokens are NOT valid for the business
    // API: they may only be presented to the dedicated /api/auth/mfa endpoints.
    if let Some(scope) = payload.get("scope").and_then(|v| v.as_str()) {
        if MFA_SCOPES.contains(&scope) {
            return Err(ApiError::unauthorized("token not valid for API access").into());
        }
    }

    let user = user::get_by_id(&state.pool, user_id)
        .await
        .map_err(db_err)?;
    let user = match user {
        Some(user) if user.is_active => user,
        _ => return Err(ApiError::unauthorized("user not found or inactive").into()),
    };
    // The session epoch must still match: a logout, a password change or
    // an MFA reset bumps it and kills the tokens issued before (F-08).
    if !crate::security::session_is_current(&payload, user.session_epoch) {
        return Err(ApiError::unauthorized("session revoked").into());
    }
    Ok(Principal::from_user(user))
}

/// `deps.require_admin` — human admin only (excludes MCP principals).
pub async fn require_admin(
    state: &FleetState,
    headers: &HeaderMap,
    ip: Option<&str>,
) -> Result<Principal, RouteError> {
    let principal = authenticate(state, headers, ip).await?;
    if !principal.is_admin() {
        let detail = if principal.actor_type == ActorType::User {
            "admin role required"
        } else {
            "this operation requires a human session"
        };
        return Err(ApiError::forbidden(detail).into());
    }
    Ok(principal)
}

/// `deps.require_operator` — admin, operator, or agent; read-only users are
/// rejected.
pub async fn require_operator(
    state: &FleetState,
    headers: &HeaderMap,
    ip: Option<&str>,
) -> Result<Principal, RouteError> {
    let principal = authenticate(state, headers, ip).await?;
    if !principal.can_execute() {
        return Err(ApiError::forbidden("operator privileges required").into());
    }
    Ok(principal)
}

/// Spend the execution budget for one principal on the given VMs: the profile
/// counter, the per-VM cap and the global cap are checked atomically, and a
/// refusal carries `Retry-After`.
pub fn consume_exec_rate(
    state: &FleetState,
    principal: &Principal,
    kind: CounterKind,
    vm_ids: &[Uuid],
    profile_cost: u32,
    global_cost: u32,
) -> Result<(), RouteError> {
    match state.rate_limiter.consume(
        &principal.rate_key(),
        principal.rate_profile,
        kind,
        vm_ids,
        profile_cost,
        global_cost,
    ) {
        Ok(()) => Ok(()),
        Err(seconds) => Err(RouteError::new(ApiError::too_many_requests(
            "rate limit exceeded; slow down",
        ))
        .with_retry_after(seconds)),
    }
}

/// `deps.principal_can_access_vm` — an admin owner's principal and human
/// admins always can; everyone else needs an entry in `user_vm_access`.
pub async fn principal_can_access_vm(
    pool: &sqlx::PgPool,
    principal: &Principal,
    vm_id: Uuid,
) -> Result<bool, DbError> {
    if principal.can_view_all_vms() {
        return Ok(true);
    }
    let Some(user) = &principal.user else {
        return Ok(false);
    };
    let ids = user::user_ids_for_vm(pool, vm_id).await?;
    Ok(ids.contains(&user.id))
}

/// `deps.accessible_vm_ids` — VM ids the principal may see, or `None` when
/// unrestricted (an admin owner's principal).
pub async fn accessible_vm_ids(
    pool: &sqlx::PgPool,
    principal: &Principal,
) -> Result<Option<Vec<Uuid>>, DbError> {
    if principal.can_view_all_vms() {
        return Ok(None);
    }
    let Some(user) = &principal.user else {
        return Ok(Some(Vec::new()));
    };
    Ok(Some(user::vm_ids_for_user(pool, user.id).await?))
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::*;
    use crate::services::mcp_tokens::ip_allowed;
    use axum::http::StatusCode;

    #[test]
    fn ip_allow_list_matches_python_ipaddress() {
        assert!(ip_allowed(Some("10.0.0.5"), None), "no rule → allowed");
        assert!(
            !ip_allowed(None, Some("10.0.0.0/8")),
            "rule, no ip → denied"
        );
        assert!(ip_allowed(Some("10.0.0.5"), Some("10.0.0.0/8")));
        assert!(!ip_allowed(Some("11.0.0.5"), Some("10.0.0.0/8")));
        assert!(ip_allowed(Some("192.168.1.9"), Some("192.168.1.9")), "/32");
        assert!(!ip_allowed(Some("192.168.1.10"), Some("192.168.1.9")));
        assert!(
            ip_allowed(Some("2001:db8::1"), Some("2001:db8::/32")),
            "IPv6"
        );
        assert!(!ip_allowed(Some("2001:db9::1"), Some("2001:db8::/32")));
        assert!(!ip_allowed(Some("nope"), Some("10.0.0.0/8")), "invalid ip");
        assert!(
            !ip_allowed(Some("10.0.0.1"), Some("garbage")),
            "invalid rule"
        );
    }

    #[test]
    fn principal_capability_matches_python() {
        let mut user = sample_user(UserRole::Operator);

        let operator = Principal::from_user(user.clone());
        assert!(operator.is_operator());
        assert!(!operator.is_admin());
        assert!(operator.can_execute());

        user.role = UserRole::Readonly;
        let readonly = Principal::from_user(user.clone());
        assert!(!readonly.can_execute(), "read-only users never execute");

        user.role = UserRole::Admin;
        let admin = Principal::from_user(user);
        assert!(admin.is_admin());

        let agent_ro = Principal::agent(sample_user(UserRole::Readonly));
        assert!(!agent_ro.is_admin() && !agent_ro.is_operator() && !agent_ro.can_execute());

        let admin_owner = sample_user(UserRole::Admin);
        let admin_owner_id = admin_owner.id;
        let agent_admin = Principal::agent(admin_owner);
        assert!(!agent_admin.is_admin(), "MCP is never admin");
        assert!(agent_admin.is_operator() && agent_admin.can_execute());
        assert!(agent_admin.can_view_all_vms());
        assert!(!agent_ro.can_view_all_vms());
        assert_eq!(agent_admin.role, UserRole::Operator);
        assert_eq!(agent_admin.actor_type, ActorType::Agent);
        assert_eq!(agent_admin.actor_id, admin_owner_id.to_string());

        assert!(
            !agent_ro.can_execute(),
            "MCP never exceeds the owner's role"
        );
    }

    #[tokio::test]
    async fn execution_rate_limit_reports_retry_after() {
        use axum::response::IntoResponse;
        let pool = crate::db::pool_options(1)
            .connect_lazy("postgres://huginn@localhost/huginn_test")
            .unwrap();
        let state = FleetState::new(
            pool,
            Config {
                rate_limit_global_per_minute: 2,
                ..Config::default()
            },
        );
        let principal = Principal::from_user(sample_user(UserRole::Operator));
        assert!(consume_exec_rate(&state, &principal, CounterKind::Action, &[], 1, 1).is_ok());
        assert!(consume_exec_rate(&state, &principal, CounterKind::Action, &[], 1, 1).is_ok());
        let error =
            consume_exec_rate(&state, &principal, CounterKind::Action, &[], 1, 1).unwrap_err();
        assert_eq!(error.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(error.detail(), "rate limit exceeded; slow down");
        let response = error.into_response();
        assert_eq!(response.headers().get("retry-after").unwrap(), "30");
    }

    #[tokio::test]
    async fn service_token_alone_requires_a_user_mcp_token() {
        let pool = crate::db::pool_options(1)
            .connect_lazy("postgres://huginn@localhost/huginn_test")
            .unwrap();
        let state = FleetState::new(
            pool,
            Config {
                mcp_service_token: "s3rvice-token".into(),
                ..Config::default()
            },
        );
        for obo in [None, Some("")] {
            let mut headers = HeaderMap::new();
            headers.insert("x-mcp-service-token", "s3rvice-token".parse().unwrap());
            if let Some(value) = obo {
                headers.insert("x-mcp-on-behalf-of", value.parse().unwrap());
            }
            let error = authenticate(&state, &headers, None)
                .await
                .expect_err("service token alone must be refused");
            assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(error.detail(), "a user MCP token is required");
        }
    }

    /// An unset (empty) service token must never authenticate a request: the
    /// MCP façade would otherwise hand the fleet-wide operator capability to
    /// anybody sending an empty `x-mcp-service-token` header.
    #[tokio::test]
    async fn an_empty_service_token_never_authenticates() {
        let pool = crate::db::pool_options(1)
            .connect_lazy("postgres://huginn@localhost/huginn_test")
            .unwrap();
        let state = FleetState::new(
            pool,
            Config {
                mcp_service_token: String::new(),
                ..Config::default()
            },
        );

        let mut headers = HeaderMap::new();
        headers.insert("x-mcp-service-token", "".parse().unwrap());
        let error = authenticate(&state, &headers, None).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(error.detail(), "invalid service token");

        // A wrong token is refused as well.
        let mut headers = HeaderMap::new();
        headers.insert("x-mcp-service-token", "nope".parse().unwrap());
        let error = authenticate(&state, &headers, None).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    }

    /// An empty presented service token is refused even when the configured
    /// one is set (an empty header must never reach the comparison).
    #[tokio::test]
    async fn an_empty_presented_service_token_is_refused() {
        let pool = crate::db::pool_options(1)
            .connect_lazy("postgres://huginn@localhost/huginn_test")
            .unwrap();
        let state = FleetState::new(
            pool,
            Config {
                mcp_service_token: "s3rvice-token".into(),
                ..Config::default()
            },
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-mcp-service-token", "".parse().unwrap());
        let error = authenticate(&state, &headers, None).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(error.detail(), "invalid service token");
    }
}
