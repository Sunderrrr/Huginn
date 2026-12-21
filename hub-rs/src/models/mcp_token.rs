//! `mcp_tokens` — per-user, named, expiring and revocable bearer tokens for
//! the MCP server (`app/models/mcp_token.py`, `app/services/mcp_tokens.py`).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::db::DbError;
pub use crate::services::rate_limit::RateProfile;

use super::enums::UserRole;
use super::user::User;

const COLUMNS: &str = "id, user_id, token_hash, name, allowed_ip, last_used_at, revoked_at, \
                       created_at, updated_at, credential_epoch, expires_at, rate_profile";

/// A named bearer token owned by one user.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct McpToken {
    pub id: Uuid,
    pub user_id: Uuid,
    /// HMAC of the secret token; the plaintext is shown once at creation.
    pub token_hash: String,
    pub name: String,
    /// Optional IP allow-list: a single IP or CIDR; NULL = usable from anywhere.
    pub allowed_ip: Option<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Owner's `credential_epoch` copied atomically when the token was minted.
    pub credential_epoch: i64,
    pub expires_at: DateTime<Utc>,
    pub rate_profile: RateProfile,
}

impl McpToken {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// Listing status against the current owner: revoked, stale credential
    /// epoch or inactive owner → `invalidated`; past expiry → `expired`.
    pub fn status(&self, owner: &User, now: DateTime<Utc>) -> &'static str {
        if self.revoked_at.is_some()
            || !owner.is_active
            || self.credential_epoch != owner.credential_epoch
        {
            "invalidated"
        } else if self.expires_at <= now {
            "expired"
        } else {
            "active"
        }
    }
}

/// Insert payload; `token_hash` is the HMAC computed by the security module.
#[derive(Debug, Clone)]
pub struct McpTokenNew {
    pub user_id: Uuid,
    pub token_hash: String,
    pub name: String,
    /// Normalized IP/CIDR allow-list (the `normalize_allowed_ip` policy lives
    /// in the service layer).
    pub allowed_ip: Option<String>,
    /// Requested lifetime in days (validated by the route, 1..=90).
    pub expires_in_days: i64,
}

/// The token plus its owner as read in one query, with the expiry and
/// credential-epoch checks evaluated by that same query.
#[derive(Debug, Clone)]
pub struct McpTokenCandidate {
    pub token: McpToken,
    pub user: User,
    pub not_expired: bool,
    pub epoch_matches: bool,
}

#[derive(sqlx::FromRow)]
struct CandidateRow {
    t_id: Uuid,
    t_user_id: Uuid,
    token_hash: String,
    name: String,
    allowed_ip: Option<String>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    t_created_at: DateTime<Utc>,
    t_updated_at: DateTime<Utc>,
    credential_epoch: i64,
    expires_at: DateTime<Utc>,
    rate_profile: RateProfile,
    not_expired: bool,
    u_id: Uuid,
    username: String,
    u_email: Option<String>,
    password_hash: Option<String>,
    oidc_subject: Option<String>,
    ldap_dn: Option<String>,
    u_role: UserRole,
    u_is_active: bool,
    last_login_at: Option<DateTime<Utc>>,
    u_created_at: DateTime<Utc>,
    u_updated_at: DateTime<Utc>,
    totp_secret_enc: Option<String>,
    totp_enabled: bool,
    totp_confirmed_at: Option<DateTime<Utc>>,
    totp_last_step: Option<i64>,
    session_epoch: i64,
    u_credential_epoch: i64,
    epoch_matches: bool,
}

impl CandidateRow {
    fn into_candidate(self) -> McpTokenCandidate {
        McpTokenCandidate {
            token: McpToken {
                id: self.t_id,
                user_id: self.t_user_id,
                token_hash: self.token_hash,
                name: self.name,
                allowed_ip: self.allowed_ip,
                last_used_at: self.last_used_at,
                revoked_at: self.revoked_at,
                created_at: self.t_created_at,
                updated_at: self.t_updated_at,
                credential_epoch: self.credential_epoch,
                expires_at: self.expires_at,
                rate_profile: self.rate_profile,
            },
            user: User {
                id: self.u_id,
                username: self.username,
                email: self.u_email,
                password_hash: self.password_hash,
                oidc_subject: self.oidc_subject,
                ldap_dn: self.ldap_dn,
                role: self.u_role,
                is_active: self.u_is_active,
                last_login_at: self.last_login_at,
                created_at: self.u_created_at,
                updated_at: self.u_updated_at,
                totp_secret_enc: self.totp_secret_enc,
                totp_enabled: self.totp_enabled,
                totp_confirmed_at: self.totp_confirmed_at,
                totp_last_step: self.totp_last_step,
                session_epoch: self.session_epoch,
                credential_epoch: self.u_credential_epoch,
            },
            not_expired: self.not_expired,
            epoch_matches: self.epoch_matches,
        }
    }
}

/// Create a token row, copying the owner's `credential_epoch` atomically in
/// the INSERT ... SELECT and setting `expires_at` from `expires_in_days`.
pub async fn create(pool: &PgPool, new: McpTokenNew) -> Result<McpToken, DbError> {
    let mut tx = pool.begin().await?;
    let token = create_tx(&mut tx, new).await?;
    tx.commit().await?;
    Ok(token)
}

/// Create a token using the caller's transaction. The owner row is locked
/// first, then the token is inserted (lock order user then token, audit last).
pub async fn create_tx(
    tx: &mut Transaction<'_, Postgres>,
    new: McpTokenNew,
) -> Result<McpToken, DbError> {
    let now = Utc::now();
    let expires_at = now + Duration::days(new.expires_in_days);
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR SHARE")
        .bind(new.user_id)
        .fetch_optional(&mut **tx)
        .await?;
    let row = sqlx::query_as::<_, McpToken>(&format!(
        "INSERT INTO mcp_tokens (id, user_id, token_hash, name, last_used_at, revoked_at, \
         created_at, updated_at, allowed_ip, credential_epoch, expires_at) \
         SELECT $1, u.id, $3, $4, NULL, NULL, $5, $5, $6, u.credential_epoch, $7 \
         FROM users u WHERE u.id = $2 \
         RETURNING {COLUMNS}"
    ))
    .bind(Uuid::new_v4())
    .bind(new.user_id)
    .bind(&new.token_hash)
    .bind(&new.name)
    .bind(now)
    .bind(&new.allowed_ip)
    .bind(expires_at)
    .fetch_one(&mut **tx)
    .await?;
    Ok(row)
}

/// Any token with this hash, revoked or not.
pub async fn get_by_token_hash(
    pool: &PgPool,
    token_hash: &str,
) -> Result<Option<McpToken>, DbError> {
    let row = sqlx::query_as::<_, McpToken>(&format!(
        "SELECT {COLUMNS} FROM mcp_tokens WHERE token_hash = $1"
    ))
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Read the token and its owner together, evaluating the expiry and
/// credential-epoch checks in the same query.
pub async fn get_candidate_by_token_hash(
    pool: &PgPool,
    token_hash: &str,
    now: DateTime<Utc>,
) -> Result<Option<McpTokenCandidate>, DbError> {
    let row = sqlx::query_as::<_, CandidateRow>(
        "SELECT t.id AS t_id, t.user_id AS t_user_id, t.token_hash AS token_hash, \
         t.name AS name, t.allowed_ip AS allowed_ip, t.last_used_at AS last_used_at, \
         t.revoked_at AS revoked_at, t.created_at AS t_created_at, \
         t.updated_at AS t_updated_at, t.credential_epoch AS credential_epoch, \
         t.expires_at AS expires_at, t.rate_profile AS rate_profile, \
         (t.expires_at > $2) AS not_expired, \
         u.id AS u_id, u.username AS username, u.email AS u_email, \
         u.password_hash AS password_hash, u.oidc_subject AS oidc_subject, \
         u.ldap_dn AS ldap_dn, u.role AS u_role, u.is_active AS u_is_active, \
         u.last_login_at AS last_login_at, u.created_at AS u_created_at, \
         u.updated_at AS u_updated_at, u.totp_secret_enc AS totp_secret_enc, \
         u.totp_enabled AS totp_enabled, u.totp_confirmed_at AS totp_confirmed_at, \
         u.totp_last_step AS totp_last_step, u.session_epoch AS session_epoch, \
         u.credential_epoch AS u_credential_epoch, \
         (u.credential_epoch = t.credential_epoch) AS epoch_matches \
         FROM mcp_tokens t JOIN users u ON u.id = t.user_id \
         WHERE t.token_hash = $1",
    )
    .bind(token_hash)
    .bind(now)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(CandidateRow::into_candidate))
}

/// A user's tokens, oldest first. `active_only` skips revoked ones (the
/// service's `list_for_user` behavior).
pub async fn list_for_user(
    pool: &PgPool,
    user_id: Uuid,
    active_only: bool,
) -> Result<Vec<McpToken>, DbError> {
    let rows = sqlx::query_as::<_, McpToken>(&format!(
        "SELECT {COLUMNS} FROM mcp_tokens \
         WHERE user_id = $1 AND ($2 = false OR revoked_at IS NULL) \
         ORDER BY created_at ASC"
    ))
    .bind(user_id)
    .bind(active_only)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// All non-revoked tokens across users with their owner, oldest first (admin
/// listing), read in a single query.
pub async fn list_all_active_with_owners(pool: &PgPool) -> Result<Vec<(McpToken, User)>, DbError> {
    let rows = sqlx::query_as::<_, CandidateRow>(
        "SELECT t.id AS t_id, t.user_id AS t_user_id, t.token_hash AS token_hash, \
         t.name AS name, t.allowed_ip AS allowed_ip, t.last_used_at AS last_used_at, \
         t.revoked_at AS revoked_at, t.created_at AS t_created_at, \
         t.updated_at AS t_updated_at, t.credential_epoch AS credential_epoch, \
         t.expires_at AS expires_at, t.rate_profile AS rate_profile, \
         (t.expires_at > now()) AS not_expired, \
         u.id AS u_id, u.username AS username, u.email AS u_email, \
         u.password_hash AS password_hash, u.oidc_subject AS oidc_subject, \
         u.ldap_dn AS ldap_dn, u.role AS u_role, u.is_active AS u_is_active, \
         u.last_login_at AS last_login_at, u.created_at AS u_created_at, \
         u.updated_at AS u_updated_at, u.totp_secret_enc AS totp_secret_enc, \
         u.totp_enabled AS totp_enabled, u.totp_confirmed_at AS totp_confirmed_at, \
         u.totp_last_step AS totp_last_step, u.session_epoch AS session_epoch, \
         u.credential_epoch AS u_credential_epoch, \
         (u.credential_epoch = t.credential_epoch) AS epoch_matches \
         FROM mcp_tokens t JOIN users u ON u.id = t.user_id \
         WHERE t.revoked_at IS NULL ORDER BY t.created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let candidate = row.into_candidate();
            (candidate.token, candidate.user)
        })
        .collect())
}

/// Set the rate profile of any non-revoked token (admin action).
pub async fn set_rate_profile(
    pool: &PgPool,
    token_id: Uuid,
    rate_profile: RateProfile,
) -> Result<Option<McpToken>, DbError> {
    let row = sqlx::query_as::<_, McpToken>(&format!(
        "UPDATE mcp_tokens SET rate_profile = $2, updated_at = $3 \
         WHERE id = $1 AND revoked_at IS NULL RETURNING {COLUMNS}"
    ))
    .bind(token_id)
    .bind(rate_profile)
    .bind(Utc::now())
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Revoke a token the caller owns. False when not found / not owned / already
/// revoked (parity with `mcp_tokens.revoke`).
pub async fn revoke(pool: &PgPool, token_id: Uuid, user_id: Uuid) -> Result<bool, DbError> {
    let mut tx = pool.begin().await?;
    let revoked = revoke_tx(&mut tx, token_id, user_id).await?;
    tx.commit().await?;
    Ok(revoked)
}

/// Revoke a token using the caller's transaction. Locks the owner row before
/// the token update (lock order user then token, audit last).
pub async fn revoke_tx(
    tx: &mut Transaction<'_, Postgres>,
    token_id: Uuid,
    user_id: Uuid,
) -> Result<bool, DbError> {
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR SHARE")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?;
    let res = sqlx::query(
        "UPDATE mcp_tokens SET revoked_at = $3, updated_at = $3 \
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(token_id)
    .bind(user_id)
    .bind(Utc::now())
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Update a token's IP allow-list (caller must own it). `None` clears it.
pub async fn set_allowed_ip(
    pool: &PgPool,
    token_id: Uuid,
    user_id: Uuid,
    allowed_ip: Option<&str>,
) -> Result<Option<McpToken>, DbError> {
    let row = sqlx::query_as::<_, McpToken>(&format!(
        "UPDATE mcp_tokens SET allowed_ip = $3, updated_at = $4 \
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL \
         RETURNING {COLUMNS}"
    ))
    .bind(token_id)
    .bind(user_id)
    .bind(allowed_ip)
    .bind(Utc::now())
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Bump `last_used_at` on successful resolution.
pub async fn touch_last_used(
    pool: &PgPool,
    token_id: Uuid,
    at: DateTime<Utc>,
) -> Result<Option<McpToken>, DbError> {
    let row = sqlx::query_as::<_, McpToken>(&format!(
        "UPDATE mcp_tokens SET last_used_at = $2, updated_at = $2 \
         WHERE id = $1 RETURNING {COLUMNS}"
    ))
    .bind(token_id)
    .bind(at)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}
