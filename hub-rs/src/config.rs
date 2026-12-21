//! Hub configuration, loaded from environment (prefix `HUGINN_`).
//! Mirrors hub/app/config.py, including `validate_for_prod` fail-closed rules.

use serde::Deserialize;
use std::collections::{HashMap, HashSet};

/// Minimum length for the human-typed bootstrap admin password.
const BOOTSTRAP_ADMIN_PASSWORD_MIN_LEN: usize = 12;

/// Upper bound for the retention window settings (100 years).
pub const MAX_RETENTION_DAYS: i64 = 36_500;

/// Pending tasks older than this are cancelled by the sweeper and refused at
/// claim time. `0` disables the expiry.
pub const DEFAULT_PENDING_TASK_MAX_AGE_HOURS: u64 = 24;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    // Core
    pub env: String, // "dev" | "prod"
    pub log_level: String,

    // Database
    pub database_url: String,
    pub db_pool_size: u32,
    pub db_max_overflow: u32,

    // Security
    pub jwt_secret: String,
    pub jwt_algorithm: String,
    pub access_token_ttl_minutes: i64,
    pub secret_hash_key: String,
    pub mcp_service_token: String,
    /// Dedicated key for reversible encryption of TOTP secrets at rest. MUST
    /// be distinct from jwt_secret/secret_hash_key (a Fernet key is derived).
    pub mfa_encryption_key: String,
    pub mfa_challenge_ttl_minutes: i64,
    pub require_admin_mfa: bool,
    /// When OIDC is enabled, password login is disabled unless true (unsafe
    /// opt-in). With OIDC off, password login is always available.
    pub allow_password_login: bool,

    // WebAuthn / passkeys (empty rp_id => passkeys off)
    pub webauthn_rp_id: String,
    pub webauthn_rp_name: String,
    pub webauthn_origin: String,
    pub webauthn_user_verification: String,

    // TLS policy for hub<->worker
    pub require_tls: bool,
    /// Trust `X-Forwarded-For` for the client IP (rate-limit keys, audit
    /// attribution, MCP token allow-lists). Fail-closed default (H-1): OFF
    /// unless explicitly enabled AND the deployment sits behind a reverse
    /// proxy that OVERWRITES the header — the bundled `deploy/Caddyfile`
    /// stamps `header_up X-Forwarded-For {remote_host}` on `/api/*`, so the
    /// value the hub reads is the proxy-appended (last) hop, which the client
    /// cannot forge. With the header merely *appended* by an untrusted hop,
    /// every list entry would be client-controlled.
    pub trust_forwarded_for: bool,

    // CORS: comma-separated origins. Empty disables CORS.
    pub cors_origins_csv: String,

    // Bootstrap admin
    pub bootstrap_admin_username: String,
    pub bootstrap_admin_password: Option<String>,

    // OIDC / Authentik. These environment values only seed the admin-managed
    // settings row on first boot; afterwards OIDC is configured in the web app.
    pub oidc_enabled: bool,
    pub oidc_provider_name: String,
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub oidc_redirect_url: String,
    pub oidc_post_login_redirect: String,

    // Execution limits
    pub max_body_bytes: usize,
    pub max_output_bytes: usize,
    pub default_task_timeout_seconds: u64,
    pub task_dead_letter_retries: i32,
    /// Maximum age of a pending task before it is cancelled. `0` disables it.
    pub pending_task_max_age_hours: u64,
    pub rate_limit_enroll_per_minute: u32,
    pub rate_limit_vm_per_minute: u32,
    pub rate_limit_global_per_minute: u32,
    pub heartbeat_offline_seconds: u64,
    /// Days before finished task output is wiped (0 = never).
    pub task_output_retention_days: i64,
    /// Days before finished task rows are deleted (0 = never).
    pub task_retention_days: i64,
    /// Days before browser captures and steps are wiped (0 = never).
    pub browser_output_retention_days: i64,

    // Worker update / release source
    pub target_worker_version: String,
    pub target_release_repo: String,
    pub allowed_release_domains_csv: String,
}

impl Default for Config {
    fn default() -> Self {
        // Defaults mirror app/config.py exactly.
        Self {
            env: "dev".into(),
            log_level: "INFO".into(),
            database_url: "postgresql+asyncpg://huginn:huginn@localhost:5432/huginn".into(),
            db_pool_size: 20,
            db_max_overflow: 30,
            jwt_secret: "change-me-please-generate-a-real-secret".into(),
            jwt_algorithm: "HS256".into(),
            access_token_ttl_minutes: 60,
            secret_hash_key: "change-me-another-32-byte-secret".into(),
            mcp_service_token: "change-me-mcp-service-token".into(),
            mfa_encryption_key: "change-me-mfa-encryption-key-32b".into(),
            mfa_challenge_ttl_minutes: 5,
            require_admin_mfa: true,
            allow_password_login: false,
            webauthn_rp_id: String::new(),
            webauthn_rp_name: "Huginn".into(),
            webauthn_origin: String::new(),
            webauthn_user_verification: "preferred".into(),
            require_tls: true,
            // H-1: fail-closed. Enable (HUGINN_TRUST_FORWARDED_FOR=true) only
            // behind a proxy that overwrites the header — see the field docs.
            trust_forwarded_for: false,
            cors_origins_csv: String::new(),
            bootstrap_admin_username: "admin".into(),
            bootstrap_admin_password: None,
            oidc_enabled: false,
            oidc_provider_name: "SSO".into(),
            oidc_issuer: String::new(),
            oidc_client_id: String::new(),
            oidc_client_secret: String::new(),
            oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
            oidc_post_login_redirect: String::new(),
            max_body_bytes: 65_536,
            max_output_bytes: 1_048_576,
            default_task_timeout_seconds: 60,
            task_dead_letter_retries: 3,
            pending_task_max_age_hours: DEFAULT_PENDING_TASK_MAX_AGE_HOURS,
            rate_limit_enroll_per_minute: 30,
            rate_limit_vm_per_minute: 60,
            rate_limit_global_per_minute: 600,
            heartbeat_offline_seconds: 120,
            task_output_retention_days: 30,
            task_retention_days: 365,
            browser_output_retention_days: 7,
            target_worker_version: "v1.0.0".into(),
            // Upstream repository — the default release source for worker
            // self-updates; override with HUGINN_TARGET_RELEASE_REPO.
            target_release_repo: "Sunderrrr/Huginn".into(),
            allowed_release_domains_csv: "github.com,objects.githubusercontent.com".into(),
        }
    }
}

/// Resolve the database URL from `HUGINN_DATABASE_URL`; an unset or blank
/// value uses the server default. `DATABASE_URL` is deliberately ignored so
/// the server and the CLI always target the same database.
pub fn resolve_database_url(env: &HashMap<String, String>) -> String {
    env.get("HUGINN_DATABASE_URL")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| Config::default().database_url)
}

pub fn read_huginn_env<I>(vars: I) -> Result<HashMap<String, String>, String>
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    let mut env = HashMap::new();
    for (key, value) in vars {
        let Some(name) = key.to_str() else {
            continue;
        };
        if !name.starts_with("HUGINN_") {
            continue;
        }
        let Some(value) = value.to_str() else {
            return Err(format!("{name} must be valid UTF-8"));
        };
        env.insert(name.to_owned(), value.to_owned());
    }
    Ok(env)
}

#[allow(dead_code)] // API surface: consumed by the router assembly/CORS layer
/// Extract the password from a PostgreSQL connection URL
/// (`postgresql://user:pass@host/db`), if any.
fn database_password(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next()?;
    let creds = authority.rsplit_once('@')?.0;
    let (_, password) = creds.split_once(':')?;
    if password.is_empty() {
        None
    } else {
        Some(password.to_owned())
    }
}

impl Config {
    /// Load from the process environment (`HUGINN_*`), starting from defaults.
    /// Boolean and numeric parsing mirrors pydantic's coercion loosely but
    /// strictly enough for deployment env files.
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(std::env::vars_os())
    }

    /// Load from the given `HUGINN_*` variables, starting from defaults.
    pub fn from_vars<I>(vars: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    {
        let mut c = Config::default();
        let envs = read_huginn_env(vars)?;
        let get = |name: &str| envs.get(name).cloned();

        if let Some(v) = get("HUGINN_ENV") {
            c.env = normalize_env(&v)?;
        }
        if let Some(v) = get("HUGINN_LOG_LEVEL") {
            c.log_level = v;
        }
        c.database_url = resolve_database_url(&envs);
        if let Some(v) = get("HUGINN_DB_POOL_SIZE") {
            c.db_pool_size = v.parse().unwrap_or(c.db_pool_size);
        }
        if let Some(v) = get("HUGINN_DB_MAX_OVERFLOW") {
            c.db_max_overflow = v.parse().unwrap_or(c.db_max_overflow);
        }
        if let Some(v) = get("HUGINN_JWT_SECRET") {
            c.jwt_secret = v;
        }
        if let Some(v) = get("HUGINN_JWT_ALGORITHM") {
            c.jwt_algorithm = validate_jwt_algorithm(&v)?;
        }
        if let Some(v) = get("HUGINN_ACCESS_TOKEN_TTL_MINUTES") {
            c.access_token_ttl_minutes = v.parse().unwrap_or(c.access_token_ttl_minutes);
        }
        if let Some(v) = get("HUGINN_SECRET_HASH_KEY") {
            c.secret_hash_key = v;
        }
        if let Some(v) = get("HUGINN_MCP_SERVICE_TOKEN") {
            c.mcp_service_token = v;
        }
        if let Some(v) = get("HUGINN_MFA_ENCRYPTION_KEY") {
            c.mfa_encryption_key = v;
        }
        if let Some(v) = get("HUGINN_MFA_CHALLENGE_TTL_MINUTES") {
            c.mfa_challenge_ttl_minutes = v.parse().unwrap_or(c.mfa_challenge_ttl_minutes);
        }
        if let Some(v) = get("HUGINN_REQUIRE_ADMIN_MFA") {
            c.require_admin_mfa = parse_bool(&v, c.require_admin_mfa);
        }
        if let Some(v) = get("HUGINN_ALLOW_PASSWORD_LOGIN") {
            c.allow_password_login = parse_bool(&v, c.allow_password_login);
        }
        if let Some(v) = get("HUGINN_WEBAUTHN_RP_ID") {
            c.webauthn_rp_id = v;
        }
        if let Some(v) = get("HUGINN_WEBAUTHN_RP_NAME") {
            c.webauthn_rp_name = v;
        }
        if let Some(v) = get("HUGINN_WEBAUTHN_ORIGIN") {
            c.webauthn_origin = v;
        }
        if let Some(v) = get("HUGINN_WEBAUTHN_USER_VERIFICATION") {
            c.webauthn_user_verification = v;
        }
        if let Some(v) = get("HUGINN_REQUIRE_TLS") {
            c.require_tls = parse_bool(&v, c.require_tls);
        }
        if let Some(v) = get("HUGINN_TRUST_FORWARDED_FOR") {
            c.trust_forwarded_for = parse_bool(&v, c.trust_forwarded_for);
        }
        if let Some(v) = get("HUGINN_CORS_ORIGINS") {
            c.cors_origins_csv = v;
        }
        if let Some(v) = get("HUGINN_BOOTSTRAP_ADMIN_USERNAME") {
            c.bootstrap_admin_username = v;
        }
        if let Some(v) = get("HUGINN_BOOTSTRAP_ADMIN_PASSWORD") {
            c.bootstrap_admin_password = Some(v);
        }
        if let Some(v) = get("HUGINN_OIDC_ENABLED") {
            c.oidc_enabled = parse_bool(&v, c.oidc_enabled);
        }
        if let Some(v) = get("HUGINN_OIDC_PROVIDER_NAME") {
            c.oidc_provider_name = v;
        }
        if let Some(v) = get("HUGINN_OIDC_ISSUER") {
            c.oidc_issuer = v;
        }
        if let Some(v) = get("HUGINN_OIDC_CLIENT_ID") {
            c.oidc_client_id = v;
        }
        if let Some(v) = get("HUGINN_OIDC_CLIENT_SECRET") {
            c.oidc_client_secret = v;
        }
        if let Some(v) = get("HUGINN_OIDC_REDIRECT_URL") {
            c.oidc_redirect_url = v;
        }
        if let Some(v) = get("HUGINN_OIDC_POST_LOGIN_REDIRECT") {
            c.oidc_post_login_redirect = v;
        }
        if let Some(v) = get("HUGINN_MAX_BODY_BYTES") {
            c.max_body_bytes = v.parse().unwrap_or(c.max_body_bytes);
        }
        if let Some(v) = get("HUGINN_MAX_OUTPUT_BYTES") {
            c.max_output_bytes = v.parse().unwrap_or(c.max_output_bytes);
        }
        if let Some(v) = get("HUGINN_DEFAULT_TASK_TIMEOUT_SECONDS") {
            c.default_task_timeout_seconds = v.parse().unwrap_or(c.default_task_timeout_seconds);
        }
        if let Some(v) = get("HUGINN_TASK_DEAD_LETTER_RETRIES") {
            c.task_dead_letter_retries = v.parse().unwrap_or(c.task_dead_letter_retries);
        }
        if let Some(v) = get("HUGINN_PENDING_TASK_MAX_AGE_HOURS") {
            c.pending_task_max_age_hours = v.parse().unwrap_or(c.pending_task_max_age_hours);
        }
        if let Some(v) = get("HUGINN_RATE_LIMIT_ENROLL_PER_MINUTE") {
            c.rate_limit_enroll_per_minute =
                parse_rate_limit("HUGINN_RATE_LIMIT_ENROLL_PER_MINUTE", &v)?;
        }
        if let Some(v) = get("HUGINN_RATE_LIMIT_VM_PER_MINUTE") {
            c.rate_limit_vm_per_minute = parse_rate_limit("HUGINN_RATE_LIMIT_VM_PER_MINUTE", &v)?;
        }
        if let Some(v) = get("HUGINN_RATE_LIMIT_GLOBAL_PER_MINUTE") {
            c.rate_limit_global_per_minute =
                parse_rate_limit("HUGINN_RATE_LIMIT_GLOBAL_PER_MINUTE", &v)?;
        }
        // HUGINN_RATE_LIMIT_EXEC_PER_MINUTE is deprecated and ignored.
        if let Some(v) = get("HUGINN_HEARTBEAT_OFFLINE_SECONDS") {
            c.heartbeat_offline_seconds = v.parse().unwrap_or(c.heartbeat_offline_seconds);
        }
        if let Some(v) = get("HUGINN_TASK_OUTPUT_RETENTION_DAYS") {
            c.task_output_retention_days = parse_retention_days(&v, c.task_output_retention_days);
        }
        if let Some(v) = get("HUGINN_TASK_RETENTION_DAYS") {
            c.task_retention_days = parse_retention_days(&v, c.task_retention_days);
        }
        if let Some(v) = get("HUGINN_BROWSER_OUTPUT_RETENTION_DAYS") {
            c.browser_output_retention_days =
                parse_retention_days(&v, c.browser_output_retention_days);
        }
        if let Some(v) = get("HUGINN_TARGET_WORKER_VERSION") {
            c.target_worker_version = v;
        }
        if let Some(v) = get("HUGINN_TARGET_RELEASE_REPO") {
            c.target_release_repo = v;
        }
        if let Some(v) = get("HUGINN_ALLOWED_RELEASE_DOMAINS") {
            c.allowed_release_domains_csv = v;
        }
        Ok(c)
    }

    pub fn is_prod(&self) -> bool {
        matches!(
            self.env.trim().to_ascii_lowercase().as_str(),
            "prod" | "production"
        )
    }

    pub fn allowed_release_domains(&self) -> Vec<String> {
        csv(&self.allowed_release_domains_csv)
    }

    /// True when a secret still carries a shipped placeholder. The check is
    /// case-insensitive and covers the `CHANGE_ME_…` spelling used by
    /// `deploy/.env.prod.example` (the lowercase `change-me…` of
    /// `.env.example` was the only marker recognised before, so a prod
    /// deployment that copied the prod example verbatim slipped through the
    /// placeholder check).
    fn is_placeholder_secret(value: &str) -> bool {
        let v = value.trim().to_lowercase();
        v.starts_with("change-me")
            || v.starts_with("change_me")
            || v.starts_with("changeme")
            || v.starts_with("replace-me")
            || v.starts_with("replace_me")
            || v.starts_with("your-")
            || v.starts_with("your_")
    }

    fn has_enough_distinct_chars(value: &str) -> bool {
        value.chars().collect::<HashSet<_>>().len() >= 8
    }

    /// Fail closed if deployed to prod with placeholder/weak/duplicate secrets.
    /// Mirrors Settings.validate_for_prod (raises RuntimeError in Python).
    pub fn validate_for_prod(&self) -> Result<(), String> {
        normalize_env(&self.env)?;
        validate_jwt_algorithm(&self.jwt_algorithm)?;
        if !self.is_prod() {
            return Ok(());
        }
        let checks = [
            ("HUGINN_JWT_SECRET", &self.jwt_secret),
            ("HUGINN_SECRET_HASH_KEY", &self.secret_hash_key),
            ("HUGINN_MCP_SERVICE_TOKEN", &self.mcp_service_token),
            ("HUGINN_MFA_ENCRYPTION_KEY", &self.mfa_encryption_key),
        ];
        let mut weak: Vec<&str> = checks
            .iter()
            .filter(|(_, v)| {
                Self::is_placeholder_secret(v)
                    || v.len() < 32
                    || !Self::has_enough_distinct_chars(v)
            })
            .map(|(name, _)| *name)
            .collect();
        for i in 0..checks.len() {
            for j in (i + 1)..checks.len() {
                if checks[i].1 == checks[j].1 {
                    for name in [checks[i].0, checks[j].0] {
                        if !weak.contains(&name) {
                            weak.push(name);
                        }
                    }
                }
            }
        }
        // The database password lives inside the connection URL and is just as
        // sensitive: refuse the shipped placeholders there too (no length
        // rule — a short password can be legitimate for an internal DB).
        if let Some(pw) = database_password(&self.database_url) {
            if Self::is_placeholder_secret(&pw) {
                weak.push("HUGINN_DATABASE_URL (password)");
            }
        }
        if let Some(pw) = &self.bootstrap_admin_password {
            // An empty value disables the bootstrap in main.rs, so it stays
            // valid. Otherwise refuse shipped placeholders and short passwords.
            if !pw.is_empty()
                && (Self::is_placeholder_secret(pw)
                    || pw.trim().chars().count() < BOOTSTRAP_ADMIN_PASSWORD_MIN_LEN)
            {
                weak.push("HUGINN_BOOTSTRAP_ADMIN_PASSWORD");
            }
        }
        if !weak.is_empty() {
            let mut names: Vec<&str> = weak.clone();
            names.sort_unstable();
            return Err(format!(
                "refusing to start in prod with placeholder, weak or duplicate secrets: {} (each secret must be distinct and contain at least 8 different characters; generate them separately with: openssl rand -hex 32)",
                names.join(", ")
            ));
        }
        Ok(())
    }
}

fn normalize_env(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    match value.as_str() {
        "prod" | "production" | "dev" | "development" | "test" => Ok(value),
        _ => Err(format!(
            "HUGINN_ENV={raw:?} is not supported; expected one of prod, production, dev, development, test"
        )),
    }
}

fn validate_jwt_algorithm(raw: &str) -> Result<String, String> {
    if raw.trim().eq_ignore_ascii_case("HS256") {
        Ok("HS256".to_owned())
    } else {
        Err(format!(
            "HUGINN_JWT_ALGORITHM={raw:?} is not supported; only HS256 is implemented"
        ))
    }
}

fn parse_rate_limit(name: &str, raw: &str) -> Result<u32, String> {
    let value = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("{name} must be a positive integer"))?;
    if value == 0 {
        return Err(format!("{name} must be a positive integer"));
    }
    Ok(value)
}

fn parse_retention_days(raw: &str, fallback: i64) -> i64 {
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|value| *value >= 0)
        .map(|value| value.min(MAX_RETENTION_DAYS))
        .unwrap_or(fallback)
}

fn parse_bool(raw: &str, fallback: bool) -> bool {
    match raw.trim().to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        _ => fallback,
    }
}

#[allow(dead_code)] // used by the Config methods above
fn csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_detection_is_case_insensitive() {
        assert!(Config::is_placeholder_secret(
            "CHANGE_ME_openssl_rand_hex_32"
        ));
        assert!(Config::is_placeholder_secret("change-me-please"));
        assert!(Config::is_placeholder_secret("ChangeMe"));
        assert!(Config::is_placeholder_secret("replace_me_x"));
        assert!(!Config::is_placeholder_secret(
            "b09d3355e656680956f1ce0eb145eccb280b50e1a55d7b40c5a4f4d841314324"
        ));
    }

    #[cfg(unix)]
    fn os_bytes(bytes: &[u8]) -> std::ffi::OsString {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(bytes.to_vec())
    }

    #[cfg(unix)]
    #[test]
    fn read_huginn_env_ignores_non_utf8_names() {
        let env = read_huginn_env([
            (os_bytes(b"HUGINN_\xff"), std::ffi::OsString::from("value")),
            (os_bytes(b"OTHER_\xff"), os_bytes(b"\xff\xfe")),
            (
                std::ffi::OsString::from("HUGINN_ENV"),
                std::ffi::OsString::from("prod"),
            ),
        ])
        .expect("non-UTF8 names are ignored");
        assert_eq!(env.len(), 1);
        assert_eq!(env.get("HUGINN_ENV").map(String::as_str), Some("prod"));
    }

    #[cfg(unix)]
    #[test]
    fn read_huginn_env_ignores_non_utf8_values_of_other_vars() {
        let env = read_huginn_env([
            (std::ffi::OsString::from("OTHER_VAR"), os_bytes(b"\xff\xfe")),
            (
                std::ffi::OsString::from("HUGINN_ENV"),
                std::ffi::OsString::from("prod"),
            ),
        ])
        .expect("non-HUGINN_ values are ignored");
        assert_eq!(env.len(), 1);
        assert_eq!(env.get("HUGINN_ENV").map(String::as_str), Some("prod"));
    }

    #[cfg(unix)]
    #[test]
    fn read_huginn_env_rejects_non_utf8_values_of_huginn_vars() {
        let result = read_huginn_env([(
            std::ffi::OsString::from("HUGINN_JWT_SECRET"),
            os_bytes(b"super-secret\xff"),
        )]);
        let err = match result {
            Ok(_) => String::from("<no error>"),
            Err(err) => err,
        };
        assert!(
            err.contains("HUGINN_JWT_SECRET"),
            "error must name the variable, got: {err}"
        );
        assert!(
            !err.contains("super-secret"),
            "error must not leak the value: {err}"
        );
    }

    #[test]
    fn default_database_url_parses_with_sqlx() {
        let url = Config::default().database_url;
        let opts = url
            .parse::<sqlx::postgres::PgConnectOptions>()
            .expect("default database_url must parse with sqlx");
        assert_eq!(opts.get_host(), "localhost");
        assert_eq!(opts.get_database(), Some("huginn"));
    }

    #[test]
    fn database_url_resolution_matches_the_server_rule() {
        let default = Config::default().database_url;
        let present = HashMap::from([(
            "HUGINN_DATABASE_URL".to_string(),
            "postgresql://u:pw@db:5432/huginn".to_string(),
        )]);
        assert_eq!(
            resolve_database_url(&present),
            "postgresql://u:pw@db:5432/huginn"
        );
        assert_eq!(resolve_database_url(&HashMap::new()), default);

        let empty = HashMap::from([("HUGINN_DATABASE_URL".to_string(), String::new())]);
        assert_eq!(resolve_database_url(&empty), default);
        let blank = HashMap::from([("HUGINN_DATABASE_URL".to_string(), "   ".to_string())]);
        assert_eq!(resolve_database_url(&blank), default);

        let legacy_only = HashMap::from([(
            "DATABASE_URL".to_string(),
            "postgresql://other:other@other:5432/other".to_string(),
        )]);
        assert_eq!(
            resolve_database_url(&legacy_only),
            default,
            "DATABASE_URL alone must be ignored"
        );

        let both = HashMap::from([
            (
                "DATABASE_URL".to_string(),
                "postgresql://other:other@other:5432/other".to_string(),
            ),
            (
                "HUGINN_DATABASE_URL".to_string(),
                "postgresql://u:pw@db:5432/huginn".to_string(),
            ),
        ]);
        assert_eq!(
            resolve_database_url(&both),
            "postgresql://u:pw@db:5432/huginn"
        );
    }

    #[test]
    fn database_password_is_read_from_the_connection_url() {
        assert_eq!(
            database_password("postgresql://huginn:s3cret@db:5432/huginn").as_deref(),
            Some("s3cret")
        );
        assert_eq!(
            database_password("postgres://u:p%40ss@db/h").as_deref(),
            Some("p%40ss")
        );
        assert_eq!(database_password("postgresql://db:5432/huginn"), None);
    }

    fn strong_secret(prefix: &str) -> String {
        format!("{prefix}-0123456789abcdefghijklmnopqrstuvwxyz")
    }

    #[test]
    fn is_prod_accepts_prod_and_production_case_and_whitespace_insensitively() {
        for value in [
            "prod",
            "PROD",
            " prod ",
            "production",
            "Production",
            " PRODUCTION\t",
        ] {
            let config = Config {
                env: value.into(),
                ..Default::default()
            };
            assert!(config.is_prod(), "env {value:?} must be prod");
        }
        for value in ["dev", "development", "test", "DEV", " test "] {
            let config = Config {
                env: value.into(),
                ..Default::default()
            };
            assert!(!config.is_prod(), "env {value:?} is not prod");
        }
    }

    #[test]
    fn normalize_env_accepts_supported_values() {
        for (raw, expected) in [
            ("prod", "prod"),
            ("PRODUCTION", "production"),
            (" dev ", "dev"),
            ("development", "development"),
            ("TEST", "test"),
        ] {
            let normalized = normalize_env(raw).expect("supported HUGINN_ENV must load");
            assert_eq!(normalized, expected, "HUGINN_ENV={raw:?}");
        }
    }

    #[test]
    fn normalize_env_rejects_unsupported_values() {
        let err = normalize_env("staging").expect_err("unsupported HUGINN_ENV must refuse startup");
        assert!(
            err.contains("HUGINN_ENV"),
            "error must name the variable: {err}"
        );
    }

    #[test]
    fn from_vars_loads_supported_huginn_env_values() {
        for (raw, expected_prod) in [
            ("prod", true),
            ("PRODUCTION", true),
            (" dev ", false),
            ("development", false),
            ("TEST", false),
        ] {
            let config = Config::from_vars([(
                std::ffi::OsString::from("HUGINN_ENV"),
                std::ffi::OsString::from(raw),
            )])
            .unwrap_or_else(|err| panic!("HUGINN_ENV={raw:?} must load: {err}"));
            assert_eq!(config.is_prod(), expected_prod, "HUGINN_ENV={raw:?}");
        }
    }

    #[test]
    fn from_vars_rejects_unsupported_huginn_env() {
        let err = Config::from_vars([(
            std::ffi::OsString::from("HUGINN_ENV"),
            std::ffi::OsString::from("staging"),
        )])
        .expect_err("HUGINN_ENV=staging must refuse startup");
        assert!(
            err.contains("HUGINN_ENV"),
            "error must name the variable: {err}"
        );
    }

    #[test]
    fn from_vars_rejects_unsupported_jwt_algorithm() {
        let err = Config::from_vars([
            (
                std::ffi::OsString::from("HUGINN_ENV"),
                std::ffi::OsString::from("dev"),
            ),
            (
                std::ffi::OsString::from("HUGINN_JWT_ALGORITHM"),
                std::ffi::OsString::from("RS256"),
            ),
        ])
        .expect_err("HUGINN_JWT_ALGORITHM=RS256 must refuse startup");
        assert!(
            err.contains("HUGINN_JWT_ALGORITHM"),
            "error must name the variable: {err}"
        );
    }

    #[test]
    fn validate_jwt_algorithm_accepts_hs256() {
        assert_eq!(validate_jwt_algorithm("HS256").unwrap(), "HS256");
    }

    #[test]
    fn validate_jwt_algorithm_rejects_non_hs256() {
        let err = validate_jwt_algorithm("RS256")
            .expect_err("non-HS256 jwt algorithm must refuse startup");
        assert!(
            err.contains("HUGINN_JWT_ALGORITHM"),
            "error must name the variable: {err}"
        );
    }

    #[test]
    fn validate_for_prod_rejects_a_placeholder_database_password() {
        let mut c = Config {
            env: "prod".into(),
            jwt_secret: strong_secret("jwt"),
            secret_hash_key: strong_secret("hash"),
            mcp_service_token: strong_secret("mcp"),
            mfa_encryption_key: strong_secret("mfa"),
            database_url: "postgresql://huginn:CHANGE_ME_strong_db_password@db/huginn".into(),
            ..Default::default()
        };
        let err = c.validate_for_prod().expect_err("must refuse");
        assert!(err.contains("DATABASE_URL"), "{err}");
        // A real (even short) password is fine.
        c.database_url = "postgresql://huginn:x@db/huginn".into();
        assert!(c.validate_for_prod().is_ok());
    }

    #[test]
    fn validate_for_prod_rejects_placeholders_and_short_secrets() {
        let mut c = Config {
            env: "prod".into(),
            ..Default::default()
        };
        let err = c.validate_for_prod().unwrap_err();
        assert!(err.contains("HUGINN_JWT_SECRET"));
        assert!(err.contains("change-me") || err.contains("openssl"));

        c.jwt_secret = strong_secret("jwt");
        c.secret_hash_key = strong_secret("hash");
        c.mcp_service_token = strong_secret("mcp");
        c.mfa_encryption_key = strong_secret("mfa");
        assert!(c.validate_for_prod().is_ok());
    }

    #[test]
    fn validate_for_prod_rejects_duplicate_secrets_and_names_only_variables() {
        let mut c = prod_with_strong_secrets();
        c.secret_hash_key = c.jwt_secret.clone();
        let shared = c.jwt_secret.clone();
        let err = c
            .validate_for_prod()
            .expect_err("duplicate secrets must be refused");
        assert!(err.contains("HUGINN_JWT_SECRET"), "{err}");
        assert!(err.contains("HUGINN_SECRET_HASH_KEY"), "{err}");
        assert!(
            !err.contains(&shared),
            "error must not leak the secret value: {err}"
        );
        assert!(
            err.contains("openssl") || err.contains("distinct"),
            "error must say what to do: {err}"
        );
    }

    #[test]
    fn validate_for_prod_rejects_secrets_with_few_distinct_characters() {
        let mut c = prod_with_strong_secrets();
        c.jwt_secret = "a".repeat(40);
        let repeated = c.jwt_secret.clone();
        let err = c
            .validate_for_prod()
            .expect_err("low-diversity secret must be refused");
        assert!(err.contains("HUGINN_JWT_SECRET"), "{err}");
        assert!(
            !err.contains(&repeated),
            "error must not leak the secret value: {err}"
        );
        assert!(
            err.contains("openssl") || err.contains("distinct") || err.contains("different"),
            "error must say what to do: {err}"
        );
    }

    #[test]
    fn validate_for_prod_is_noop_in_dev() {
        assert!(Config::default().validate_for_prod().is_ok());
        let mut c = Config {
            env: "dev".into(),
            bootstrap_admin_password: Some("CHANGE_ME_on_first_login".into()),
            ..Default::default()
        };
        assert!(c.validate_for_prod().is_ok());
        c.bootstrap_admin_password = Some("short".into());
        assert!(c.validate_for_prod().is_ok());
    }

    fn prod_with_strong_secrets() -> Config {
        Config {
            env: "prod".into(),
            jwt_secret: strong_secret("jwt"),
            secret_hash_key: strong_secret("hash"),
            mcp_service_token: strong_secret("mcp"),
            mfa_encryption_key: strong_secret("mfa"),
            database_url: "postgresql://huginn:strong_db_password@db/huginn".into(),
            ..Default::default()
        }
    }

    #[test]
    fn validate_for_prod_rejects_placeholder_or_short_bootstrap_admin_password() {
        for bad in [
            "CHANGE_ME_on_first_login",
            "change-me-on-first-login",
            "short",
        ] {
            let mut c = prod_with_strong_secrets();
            c.bootstrap_admin_password = Some(bad.into());
            let err = c
                .validate_for_prod()
                .expect_err("must refuse bootstrap password");
            assert!(
                err.contains("HUGINN_BOOTSTRAP_ADMIN_PASSWORD"),
                "error should name the variable, got: {err}"
            );
            assert!(
                !err.contains(bad),
                "error must never leak the password value, got: {err}"
            );
        }
    }

    #[test]
    fn validate_for_prod_accepts_strong_or_absent_bootstrap_admin_password() {
        let mut c = prod_with_strong_secrets();
        assert!(c.validate_for_prod().is_ok(), "None is accepted");

        c.bootstrap_admin_password = Some("".into());
        assert!(c.validate_for_prod().is_ok(), "empty means no bootstrap");

        c.bootstrap_admin_password = Some("A1b2C3d4E5f6".into());
        assert!(
            c.validate_for_prod().is_ok(),
            "12+ char password is accepted"
        );

        c.bootstrap_admin_password = Some("correct-horse-battery".into());
        assert!(c.validate_for_prod().is_ok());
    }

    #[test]
    fn csv_parsing_matches_python() {
        assert_eq!(csv(" a, b ,,c "), vec!["a", "b", "c"]);
        assert!(csv("").is_empty());
    }

    #[test]
    fn rate_limit_values_are_positive_integers() {
        assert_eq!(
            parse_rate_limit("HUGINN_RATE_LIMIT_VM_PER_MINUTE", " 60 "),
            Ok(60)
        );
        for bad in ["0", "-1", "abc", ""] {
            let err = parse_rate_limit("HUGINN_RATE_LIMIT_VM_PER_MINUTE", bad).unwrap_err();
            assert!(err.contains("HUGINN_RATE_LIMIT_VM_PER_MINUTE"), "{err}");
        }
    }

    #[test]
    fn default_rate_limits_are_valid() {
        let config = Config::default();
        assert_eq!(config.rate_limit_enroll_per_minute, 30);
        assert_eq!(config.rate_limit_vm_per_minute, 60);
        assert_eq!(config.rate_limit_global_per_minute, 600);
    }

    #[test]
    fn task_retention_defaults_and_parsing() {
        let config = Config::default();
        assert_eq!(config.task_output_retention_days, 30);
        assert_eq!(config.task_retention_days, 365);
        assert_eq!(config.browser_output_retention_days, 7);
        assert_eq!(parse_retention_days("0", 30), 0);
        assert_eq!(parse_retention_days(" 12 ", 30), 12);
        assert_eq!(parse_retention_days("-1", 30), 30);
        assert_eq!(parse_retention_days("bad", 30), 30);
    }

    #[test]
    fn retention_days_never_exceed_max() {
        for raw in ["100000000", &i64::MAX.to_string()] {
            let parsed = parse_retention_days(raw, 30);
            assert_eq!(
                parsed, MAX_RETENTION_DAYS,
                "parse_retention_days({raw:?}) returned {parsed}"
            );
        }
        let config = Config::from_vars([
            (
                std::ffi::OsString::from("HUGINN_TASK_OUTPUT_RETENTION_DAYS"),
                std::ffi::OsString::from("100000000"),
            ),
            (
                std::ffi::OsString::from("HUGINN_TASK_RETENTION_DAYS"),
                std::ffi::OsString::from("100000000"),
            ),
            (
                std::ffi::OsString::from("HUGINN_BROWSER_OUTPUT_RETENTION_DAYS"),
                std::ffi::OsString::from("100000000"),
            ),
        ])
        .expect("config parses");
        assert_eq!(config.task_output_retention_days, MAX_RETENTION_DAYS);
        assert_eq!(config.task_retention_days, MAX_RETENTION_DAYS);
        assert_eq!(config.browser_output_retention_days, MAX_RETENTION_DAYS);
    }

    #[test]
    fn pending_task_max_age_defaults_to_24_hours() {
        assert_eq!(Config::default().pending_task_max_age_hours, 24);
    }
}
