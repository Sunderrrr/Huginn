//! MCP token lifetime resolution (`app/services/mcp_tokens.py`) and the single
//! IP allow-list policy shared by the fleet, auth and admin routes.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::db::DbError;
use crate::models::mcp_token::{McpTokenCandidate, RateProfile};
use crate::models::user::User;
use crate::security::SecurityConfig;

/// The resolved token identity plus its owner: the fleet principal keys its
/// rate bucket on `token_id` and uses `rate_profile` without another DB read.
#[derive(Debug, Clone)]
pub struct ResolvedToken {
    pub user: User,
    pub token_id: Uuid,
    pub rate_profile: RateProfile,
}

/// Default and maximum lifetime of an MCP token, in days.
pub const DEFAULT_EXPIRES_IN_DAYS: i64 = 90;
pub const MAX_EXPIRES_IN_DAYS: i64 = 90;

pub type McpTokenFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The data access [`resolve`] needs. Implemented by `PgPool` in production
/// and by the admin store for the `/api/mcp/whoami` façade.
pub trait McpTokenSource {
    fn candidate(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> McpTokenFuture<'_, Result<Option<McpTokenCandidate>, DbError>>;

    fn touch(&self, token_id: Uuid, at: DateTime<Utc>) -> McpTokenFuture<'_, Result<(), DbError>>;
}

impl McpTokenSource for sqlx::PgPool {
    fn candidate(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> McpTokenFuture<'_, Result<Option<McpTokenCandidate>, DbError>> {
        let token_hash = token_hash.to_owned();
        Box::pin(async move {
            crate::models::mcp_token::get_candidate_by_token_hash(self, &token_hash, now).await
        })
    }

    fn touch(&self, token_id: Uuid, at: DateTime<Utc>) -> McpTokenFuture<'_, Result<(), DbError>> {
        Box::pin(async move {
            crate::models::mcp_token::touch_last_used(self, token_id, at)
                .await
                .map(|_| ())
        })
    }
}

/// `mcp_tokens.resolve` — map a presented token to its active owner, identity
/// and rate profile, or `None`. One resolver for the fleet, auth and admin
/// paths: hash lookup, revoked/expired check, IP allow-list, active owner,
/// credential epoch, then `last_used_at`. Rejections are logged without the
/// presented token; callers keep answering 401 `invalid MCP token`.
pub async fn resolve_token<S: McpTokenSource + ?Sized>(
    source: &S,
    security: &SecurityConfig,
    presented: &str,
    client_ip: Option<&str>,
) -> Result<Option<ResolvedToken>, DbError> {
    if presented.is_empty() {
        tracing::warn!("MCP token rejected: empty token");
        return Ok(None);
    }
    let token_hash = security.hash_secret(presented);
    let now = Utc::now();
    let Some(candidate) = source.candidate(&token_hash, now).await? else {
        tracing::warn!("MCP token rejected: no matching token");
        return Ok(None);
    };
    let token = &candidate.token;
    if token.revoked_at.is_some() {
        tracing::warn!(token_id = %token.id, "MCP token rejected: token revoked");
        return Ok(None);
    }
    if !candidate.not_expired || token.expires_at <= now {
        tracing::warn!(token_id = %token.id, "MCP token rejected: token expired");
        return Ok(None);
    }
    if !ip_allowed(client_ip, token.allowed_ip.as_deref()) {
        tracing::warn!(
            token_id = %token.id,
            client_ip = ?client_ip,
            allowed_ip = ?token.allowed_ip,
            "MCP token rejected: client IP not in allow-list"
        );
        return Ok(None);
    }
    if !candidate.user.is_active {
        tracing::warn!(token_id = %token.id, "MCP token rejected: owner inactive");
        return Ok(None);
    }
    if !candidate.epoch_matches || token.credential_epoch != candidate.user.credential_epoch {
        tracing::warn!(
            token_id = %token.id,
            "MCP token rejected: owner credential epoch changed"
        );
        return Ok(None);
    }
    source.touch(token.id, Utc::now()).await?;
    Ok(Some(ResolvedToken {
        user: candidate.user,
        token_id: token.id,
        rate_profile: token.rate_profile,
    }))
}

/// Owner-only view of [`resolve_token`] for callers that do not need the
/// token identity.
pub async fn resolve<S: McpTokenSource + ?Sized>(
    source: &S,
    security: &SecurityConfig,
    presented: &str,
    client_ip: Option<&str>,
) -> Result<Option<User>, DbError> {
    Ok(resolve_token(source, security, presented, client_ip)
        .await?
        .map(|resolved| resolved.user))
}

/// `mcp_tokens.ip_allowed` — is `client_ip` permitted by the token's `allowed`
/// rule? No rule (`None`) → always allowed. A rule with no/invalid client IP →
/// denied.
pub fn ip_allowed(client_ip: Option<&str>, allowed: Option<&str>) -> bool {
    let Some(allowed) = allowed else {
        return true;
    };
    let Some(client_ip) = client_ip else {
        return false;
    };
    let Ok(ip) = client_ip.trim().parse::<IpAddr>() else {
        return false;
    };
    let Some((network, prefix)) = parse_network(allowed) else {
        return false;
    };
    ip_in_network(ip, network, prefix)
}

/// Parse "1.2.3.4[/32]" / "::1[/128]" into the base address and prefix length.
fn parse_network(value: &str) -> Option<(IpAddr, u32)> {
    let (addr, prefix) = match value.trim().split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix.parse::<u32>().ok()?)),
        None => (value.trim(), None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        None => Some((ip, max)),
        Some(prefix) if prefix <= max => Some((ip, prefix)),
        Some(_) => None,
    }
}

fn ip_in_network(ip: IpAddr, network: IpAddr, prefix: u32) -> bool {
    match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let (a, b) = (u32::from(a), u32::from(b));
            prefix == 0 || (a ^ b) >> (32 - prefix) == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let (a, b) = (u128::from(a), u128::from(b));
            prefix == 0 || (a ^ b) >> (128 - prefix) == 0
        }
        _ => false,
    }
}

#[cfg(test)]
mod live_tests {
    //! Resolution against a real PostgreSQL (skipped unless
    //! `HUGINN_TEST_DATABASE_URL` is set).

    use super::*;
    use crate::config::Config;
    use crate::models::enums::UserRole;
    use crate::models::mcp_token::{McpToken, McpTokenNew};
    use crate::models::user::{User, UserNew, UserPatch};
    use crate::routes::admin::AdminState;
    use crate::routes::authapi::AuthState;
    use crate::routes::fleet::FleetState;
    use crate::security::SecurityConfig;
    use axum::http::{HeaderMap, StatusCode};
    use sqlx::PgPool;

    const SERVICE_TOKEN: &str = "test-service-token";

    fn config() -> Config {
        Config {
            mcp_service_token: SERVICE_TOKEN.to_owned(),
            ..Config::default()
        }
    }

    async fn fresh_pool() -> Option<(PgPool, tokio::sync::MutexGuard<'static, ()>)> {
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

    struct Paths {
        fleet: FleetState,
        auth: AuthState,
        admin: AdminState,
        security: SecurityConfig,
    }

    fn paths(pool: &PgPool) -> Paths {
        let config = config();
        let security = SecurityConfig::new(
            &config.mfa_encryption_key,
            &config.jwt_secret,
            &config.secret_hash_key,
        );
        Paths {
            fleet: FleetState::new(pool.clone(), config.clone()),
            auth: AuthState::new(pool.clone(), config.clone()),
            admin: AdminState::new(pool.clone(), config),
            security,
        }
    }

    async fn make_user(pool: &PgPool, name: &str) -> User {
        crate::models::user::create(
            pool,
            UserNew {
                username: name.into(),
                password_hash: Some("test-hash".into()),
                role: UserRole::Operator,
                is_active: true,
                ..UserNew::default()
            },
        )
        .await
        .unwrap()
    }

    async fn mint(
        pool: &PgPool,
        security: &SecurityConfig,
        user_id: Uuid,
        plaintext: &str,
    ) -> McpToken {
        crate::models::mcp_token::create(
            pool,
            McpTokenNew {
                user_id,
                token_hash: security.hash_secret(plaintext),
                name: "test-token".into(),
                allowed_ip: None,
                expires_in_days: DEFAULT_EXPIRES_IN_DAYS,
            },
        )
        .await
        .unwrap()
    }

    fn headers(plaintext: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-mcp-service-token", SERVICE_TOKEN.parse().unwrap());
        headers.insert("x-mcp-on-behalf-of", plaintext.parse().unwrap());
        headers
    }

    async fn assert_accepted_on_all_three(paths: &Paths, user_id: Uuid, plaintext: &str) {
        let headers = headers(plaintext);
        let fleet = crate::routes::fleet::authenticate(&paths.fleet, &headers, None)
            .await
            .unwrap_or_else(|e| panic!("fleet path refused: {e:?}"));
        assert_eq!(fleet.user.map(|u| u.id), Some(user_id));
        let auth = crate::routes::authapi::get_principal(&paths.auth, &headers, None)
            .await
            .unwrap_or_else(|e| panic!("auth path refused: {e:?}"));
        assert_eq!(auth.user.map(|u| u.id), Some(user_id));
        let admin = crate::routes::admin::authenticate(&paths.admin, &headers, None)
            .await
            .unwrap_or_else(|e| panic!("admin path refused: {e:?}"));
        assert_eq!(admin.principal.user.map(|u| u.id), Some(user_id));
    }

    async fn assert_refused_on_all_three(paths: &Paths, plaintext: &str) {
        let headers = headers(plaintext);
        let error = crate::routes::fleet::authenticate(&paths.fleet, &headers, None)
            .await
            .expect_err("fleet path must refuse");
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(error.detail(), "invalid MCP token");

        let error = crate::routes::authapi::get_principal(&paths.auth, &headers, None)
            .await
            .expect_err("auth path must refuse");
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(error.detail(), "invalid MCP token");

        let error = crate::routes::admin::authenticate(&paths.admin, &headers, None)
            .await
            .expect_err("admin path must refuse");
        let response = axum::response::IntoResponse::into_response(error);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["detail"], "invalid MCP token");
    }

    #[tokio::test]
    async fn expired_token_is_refused_on_all_three_paths() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let paths = paths(&pool);
        let user = make_user(&pool, "alice").await;
        let token = mint(&pool, &paths.security, user.id, "test-secret").await;
        assert_eq!(token.credential_epoch, user.credential_epoch);

        assert_accepted_on_all_three(&paths, user.id, "test-secret").await;
        sqlx::query("UPDATE mcp_tokens SET expires_at = now() - interval '1 minute' WHERE id = $1")
            .bind(token.id)
            .execute(&pool)
            .await
            .unwrap();
        assert_refused_on_all_three(&paths, "test-secret").await;
    }

    #[tokio::test]
    async fn credential_changes_invalidate_tokens_but_logout_does_not() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let paths = paths(&pool);
        let user = make_user(&pool, "alice").await;
        mint(&pool, &paths.security, user.id, "test-secret-1").await;
        assert_accepted_on_all_three(&paths, user.id, "test-secret-1").await;

        // Password change / reset.
        crate::models::user::update_password(&pool, user.id, Some("test-hash-2"))
            .await
            .unwrap();
        assert_refused_on_all_three(&paths, "test-secret-1").await;
        let bumped = crate::models::user::get_by_id(&pool, user.id)
            .await
            .unwrap()
            .unwrap();
        let token = mint(&pool, &paths.security, user.id, "test-secret-2").await;
        assert_eq!(token.credential_epoch, bumped.credential_epoch);
        assert_accepted_on_all_three(&paths, user.id, "test-secret-2").await;

        // MFA reset.
        crate::models::user::disable_mfa(&pool, user.id)
            .await
            .unwrap();
        assert_refused_on_all_three(&paths, "test-secret-2").await;
        mint(&pool, &paths.security, user.id, "test-secret-3").await;
        assert_accepted_on_all_three(&paths, user.id, "test-secret-3").await;

        // Passkey removal.
        let cred = crate::models::webauthn::create_credential(
            &pool,
            crate::models::webauthn::CredentialNew {
                user_id: user.id,
                name: "test-key".into(),
                credential_id: "test-credential".into(),
                public_key: vec![1, 2, 3],
                sign_count: 0,
                transports: None,
                aaguid: None,
            },
        )
        .await
        .unwrap();
        assert!(
            crate::models::webauthn::delete_credential_guarded(&pool, cred.id, user.id)
                .await
                .unwrap()
        );
        assert_refused_on_all_three(&paths, "test-secret-3").await;
        mint(&pool, &paths.security, user.id, "test-secret-4").await;
        assert_accepted_on_all_three(&paths, user.id, "test-secret-4").await;

        // Deactivation, then reactivation: the old token stays invalid.
        crate::models::user::update(
            &pool,
            user.id,
            UserPatch {
                is_active: Some(false),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();
        assert_refused_on_all_three(&paths, "test-secret-4").await;
        crate::models::user::update(
            &pool,
            user.id,
            UserPatch {
                is_active: Some(true),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();
        assert_refused_on_all_three(&paths, "test-secret-4").await;
        mint(&pool, &paths.security, user.id, "test-secret-5").await;
        assert_accepted_on_all_three(&paths, user.id, "test-secret-5").await;

        // Logout, role change and adding factors do NOT bump credential_epoch.
        crate::models::user::bump_session_epoch(&pool, user.id)
            .await
            .unwrap();
        assert_accepted_on_all_three(&paths, user.id, "test-secret-5").await;
        crate::models::user::update(
            &pool,
            user.id,
            UserPatch {
                role: Some(UserRole::Readonly),
                ..UserPatch::default()
            },
        )
        .await
        .unwrap();
        assert_accepted_on_all_three(&paths, user.id, "test-secret-5").await;
        crate::models::user::set_mfa(&pool, user.id, "enc-secret", Utc::now())
            .await
            .unwrap();
        assert_accepted_on_all_three(&paths, user.id, "test-secret-5").await;
        crate::models::webauthn::create_credential(
            &pool,
            crate::models::webauthn::CredentialNew {
                user_id: user.id,
                name: "another-key".into(),
                credential_id: "test-credential-2".into(),
                public_key: vec![4, 5, 6],
                sign_count: 0,
                transports: None,
                aaguid: None,
            },
        )
        .await
        .unwrap();
        assert_accepted_on_all_three(&paths, user.id, "test-secret-5").await;
    }

    #[tokio::test]
    async fn list_hides_manually_revoked_tokens_but_shows_expired_and_invalidated() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let paths = paths(&pool);
        let user = make_user(&pool, "alice").await;
        let active = mint(&pool, &paths.security, user.id, "test-secret-active").await;
        let expired = mint(&pool, &paths.security, user.id, "test-secret-expired").await;
        let invalidated = mint(&pool, &paths.security, user.id, "test-secret-invalidated").await;
        let revoked = mint(&pool, &paths.security, user.id, "test-secret-revoked").await;
        for (id, name) in [
            (active.id, "active"),
            (expired.id, "expired"),
            (invalidated.id, "invalidated"),
            (revoked.id, "revoked"),
        ] {
            sqlx::query("UPDATE mcp_tokens SET name = $2 WHERE id = $1")
                .bind(id)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query("UPDATE mcp_tokens SET expires_at = now() - interval '1 minute' WHERE id = $1")
            .bind(expired.id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE mcp_tokens SET credential_epoch = credential_epoch + 1 WHERE id = $1")
            .bind(invalidated.id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(crate::models::mcp_token::revoke(&pool, revoked.id, user.id)
            .await
            .unwrap());

        let jwt = paths
            .security
            .jwt()
            .create_access_token(
                &user.id.to_string(),
                user.role.as_str(),
                15,
                user.session_epoch,
            )
            .unwrap();
        let app = crate::routes::admin::router(paths.admin.clone());
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/mcp/tokens")
            .header("content-length", "0")
            .header("authorization", format!("Bearer {jwt}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let listed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let rows = listed.as_array().unwrap();
        assert_eq!(rows.len(), 3, "revoked token must be hidden: {listed}");
        let mut statuses = std::collections::HashMap::new();
        for row in rows {
            let name = row["name"].as_str().unwrap();
            statuses.insert(name, row["status"].as_str().unwrap());
        }
        assert_eq!(statuses.get("active"), Some(&"active"));
        assert_eq!(statuses.get("expired"), Some(&"expired"));
        assert_eq!(statuses.get("invalidated"), Some(&"invalidated"));
        assert!(!statuses.contains_key("revoked"));
    }

    #[tokio::test]
    async fn existing_tokens_expire_ninety_days_after_the_migration() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let security = paths(&pool).security;
        sqlx::query("ALTER TABLE mcp_tokens DROP COLUMN expires_at, DROP COLUMN credential_epoch")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE users DROP COLUMN credential_epoch")
            .execute(&pool)
            .await
            .unwrap();

        let user_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, oidc_subject, ldap_dn, \
             role, is_active, last_login_at, created_at, updated_at, totp_secret_enc, \
             totp_enabled, totp_confirmed_at, totp_last_step, session_epoch) \
             VALUES ($1, 'legacy', NULL, $2, NULL, NULL, 'operator'::user_role, true, NULL, \
             now(), now(), NULL, false, NULL, NULL, 0)",
        )
        .bind(user_id)
        .bind("test-hash")
        .execute(&pool)
        .await
        .unwrap();
        let token_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO mcp_tokens (id, user_id, token_hash, name, last_used_at, revoked_at, \
             created_at, updated_at, allowed_ip) \
             VALUES ($1, $2, $3, 'legacy-token', NULL, NULL, now(), now(), NULL)",
        )
        .bind(token_id)
        .bind(user_id)
        .bind(security.hash_secret("test-secret-legacy"))
        .execute(&pool)
        .await
        .unwrap();

        sqlx::raw_sql(include_str!("../../migrations/0011_mcp_token_lifetime.sql"))
            .execute(&pool)
            .await
            .unwrap();

        let (expires_at, token_epoch): (DateTime<Utc>, i64) =
            sqlx::query_as("SELECT expires_at, credential_epoch FROM mcp_tokens WHERE id = $1")
                .bind(token_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let (user_epoch,): (i64,) =
            sqlx::query_as("SELECT credential_epoch FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(token_epoch, 0);
        assert_eq!(user_epoch, 0);
        let remaining = expires_at - Utc::now();
        assert!(
            remaining > chrono::Duration::days(89) && remaining <= chrono::Duration::days(90),
            "existing token should expire 90 days after the migration, got {remaining}"
        );
        let resolved = resolve(&pool, &security, "test-secret-legacy", None)
            .await
            .unwrap()
            .expect("legacy token resolves during its 90-day window");
        assert_eq!(resolved.id, user_id);
    }
}
