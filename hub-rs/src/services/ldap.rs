//! LDAP / LDAPS authentication fallback (port of `hub/app/core/ldap.py`).
//!
//! Config lives in the DB `settings` row (admin-editable), not in environment
//! variables. The flow is the standard bind-search-bind:
//!
//! 1. Bind with a service account (`ldap_bind_dn` / `ldap_bind_password`).
//! 2. Search for the user by `ldap_user_search_filter` (`{username}` substituted
//!    and RFC 4515-escaped to prevent LDAP injection).
//! 3. Re-bind as the found DN with the supplied password to verify it.
//!
//! Both LDAPS (`ldaps://`) and StartTLS (`ldap://` + StartTLS) are supported.
//! The wire protocol itself is exercised against a real directory in
//! deployment; the injection-prevention, filter construction, enablement
//! gating, fallback ordering and user-reconciliation decisions are unit-tested
//! here (see `tests` and the note at the bottom of this file).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry, SearchOptions};

use crate::db::DbError;
use crate::models::enums::UserRole;
use crate::models::setting::Setting;
use crate::models::user::{self, User, UserNew};

/// Mirrors `_CONNECT_TIMEOUT` in `ldap.py`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for a single bind, search or unbind operation.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound for the whole bind-search-bind attempt.
pub(crate) const AUTH_TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// Configuration (DB settings row)
// ---------------------------------------------------------------------------

/// The LDAP settings, read from the DB `Setting` row (`LDAPClient(settings_row)`).
#[derive(Clone)]
pub struct LdapConfig {
    pub enabled: bool,
    pub server_url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub user_search_base: String,
    pub user_search_filter: String,
    pub start_tls: bool,
    pub use_ldaps: bool,
}

impl std::fmt::Debug for LdapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapConfig")
            .field("enabled", &self.enabled)
            .field("server_url", &self.server_url)
            .field("bind_dn", &self.bind_dn)
            .field("bind_password", &"[redacted]")
            .field("user_search_base", &self.user_search_base)
            .field("user_search_filter", &self.user_search_filter)
            .field("start_tls", &self.start_tls)
            .field("use_ldaps", &self.use_ldaps)
            .finish()
    }
}

impl LdapConfig {
    pub fn from_setting(s: &Setting) -> Self {
        Self {
            enabled: s.ldap_enabled,
            server_url: s.ldap_server_url.clone(),
            bind_dn: s.ldap_bind_dn.clone(),
            bind_password: s.ldap_bind_password.clone().unwrap_or_default(),
            user_search_base: s.ldap_user_search_base.clone(),
            user_search_filter: s.ldap_user_search_filter.clone(),
            start_tls: s.ldap_start_tls,
            use_ldaps: s.ldap_use_ldaps,
        }
    }

    /// `LDAPClient.enabled`: `ldap_enabled and ldap_server_url and
    /// ldap_user_search_base`.
    pub fn is_enabled(&self) -> bool {
        self.enabled && !self.server_url.is_empty() && !self.user_search_base.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------

/// The directory identity proved by a successful user bind (`LDAPClaims`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapClaims {
    pub dn: String,
    pub username: String,
    pub email: Option<String>,
}

// ---------------------------------------------------------------------------
// Injection-safe filter construction (pure, tested)
// ---------------------------------------------------------------------------

/// RFC 4515 LDAP filter escaping (`ldap3.utils.conv.escape_filter_chars`).
/// Escapes the injection-sensitive set — `\ * ( )` and NUL — plus any byte
/// outside printable ASCII, as `\XX` hex. This neutralises filter injection.
pub fn escape_filter_chars(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'*' => out.push_str("\\2a"),
            b'(' => out.push_str("\\28"),
            b')' => out.push_str("\\29"),
            b'\\' => out.push_str("\\5c"),
            0x00 => out.push_str("\\00"),
            0x20..=0x7e => out.push(byte as char),
            other => out.push_str(&format!("\\{other:02x}")),
        }
    }
    out
}

/// Substitute the escaped username into the search filter template
/// (`ldap_user_search_filter.replace("{username}", safe_username)`).
pub fn build_search_filter(template: &str, username: &str) -> String {
    template.replace("{username}", &escape_filter_chars(username))
}

/// Whether the login should fall back to LDAP: only when local auth did not
/// match AND LDAP is enabled (`login`'s ordering).
pub(crate) fn ldap_fallback_needed(local_matched: bool, ldap_enabled: bool) -> bool {
    !local_matched && ldap_enabled
}

/// A filter without the placeholder would substitute the same value (nothing)
/// for every login and could match an arbitrary account.
pub(crate) fn filter_has_username_placeholder(template: &str) -> bool {
    template.contains("{username}")
}

/// The directory attribute the filter compares with `{username}`.
fn filter_username_attribute(template: &str) -> Option<&str> {
    let before = template.split_once("{username}")?.0;
    let equals = before.rfind('=')?;
    let attr = before[..equals]
        .rsplit(['(', ')', '&', '|', '!'])
        .next()?
        .trim();
    if attr.is_empty()
        || !attr
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ';' | '_'))
    {
        return None;
    }
    Some(attr)
}

/// The canonical username comes from the attribute used by the search filter
/// when it has a single value equal to the typed name ignoring case. Otherwise
/// the typed name is stored in lowercase.
fn resolve_ldap_username(
    template: &str,
    typed_username: &str,
    attrs: &HashMap<String, Vec<String>>,
) -> String {
    let fallback = typed_username.to_lowercase();
    let Some(attr) = filter_username_attribute(template) else {
        return fallback;
    };
    let mut values = attrs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(attr))
        .flat_map(|(_, values)| values.iter());
    let Some(value) = values.next() else {
        return fallback;
    };
    if values.next().is_some() {
        return fallback;
    }
    if value.to_lowercase() == typed_username.to_lowercase() {
        value.clone()
    } else {
        fallback
    }
}

/// Exactly one search entry is required. Returns the count otherwise.
fn single_search_entry<T>(mut entries: Vec<T>) -> Result<T, usize> {
    if entries.len() == 1 {
        Ok(entries.remove(0))
    } else {
        Err(entries.len())
    }
}

/// Refuse an empty DN or password before a user bind (an empty DN would be an
/// anonymous bind accepted by many directories).
fn user_bind_target<'a>(dn: &'a str, password: &'a str) -> Option<(&'a str, &'a str)> {
    if dn.trim().is_empty() || password.is_empty() {
        None
    } else {
        Some((dn, password))
    }
}

/// Returns the scheme when it is `ldap` or `ldaps`, ignoring ASCII case.
pub(crate) fn ldap_scheme(url: &str) -> Option<&str> {
    let scheme = url.trim().split_once("://")?.0;
    if scheme.eq_ignore_ascii_case("ldap") || scheme.eq_ignore_ascii_case("ldaps") {
        Some(scheme)
    } else {
        None
    }
}

fn remaining_timeout(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .min(OPERATION_TIMEOUT)
}

fn unbind_with_timeout(conn: &mut LdapConn, deadline: Instant) {
    conn.with_timeout(remaining_timeout(deadline));
    let _ = conn.unbind();
}

// ---------------------------------------------------------------------------
// Client (bind-search-bind)
// ---------------------------------------------------------------------------

/// Synchronous LDAP client (`LDAPClient`). `authenticate` is blocking (ldap3 is
/// blocking) — call it from `tokio::task::spawn_blocking` in async contexts,
/// exactly like the Python `run_in_threadpool(client.authenticate, ...)`.
pub struct LdapClient {
    config: LdapConfig,
}

impl LdapClient {
    pub fn new(config: LdapConfig) -> Self {
        Self { config }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.is_enabled()
    }

    /// Return claims if the username/password bind succeeds, else `None`.
    pub fn authenticate(&self, username: &str, password: &str) -> Option<LdapClaims> {
        if !self.is_enabled() || password.is_empty() {
            return None;
        }
        if !filter_has_username_placeholder(&self.config.user_search_filter) {
            tracing::warn!(
                "LDAP authentication refused: the user search filter is missing \
                 the {{username}} placeholder"
            );
            return None;
        }
        match self.try_authenticate(username, password) {
            Ok(claims) => claims,
            Err(err) => {
                tracing::warn!("LDAP authentication error: {err}");
                None
            }
        }
    }

    fn try_authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<LdapClaims>, ldap3::LdapError> {
        let c = &self.config;
        let deadline = Instant::now() + AUTH_TIMEOUT;
        let filter = build_search_filter(&c.user_search_filter, username);

        // 1. Bind as the service account.
        let mut conn = self.connect(deadline)?;
        conn.with_timeout(remaining_timeout(deadline));
        if conn
            .simple_bind(&c.bind_dn, &c.bind_password)
            .map(|r| r.success())?
            .is_err()
        {
            tracing::warn!("LDAP service bind failed");
            unbind_with_timeout(&mut conn, deadline);
            return Ok(None);
        }

        // 2. Search for the user, asking for at most two entries to detect
        // ambiguity without downloading a large result set.
        let mut attrs = vec!["mail", "cn", "uid"];
        if let Some(attr) = filter_username_attribute(&c.user_search_filter) {
            if !attrs.iter().any(|a| a.eq_ignore_ascii_case(attr)) {
                attrs.push(attr);
            }
        }
        conn.with_search_options(SearchOptions::new().sizelimit(2));
        conn.with_timeout(remaining_timeout(deadline));
        let mut stream =
            conn.streaming_search(&c.user_search_base, Scope::Subtree, &filter, attrs)?;
        let mut raw_entries = Vec::new();
        let mut search_deadline_hit = false;
        loop {
            if Instant::now() >= deadline {
                search_deadline_hit = true;
                break;
            }
            match stream.next()? {
                Some(raw) => {
                    raw_entries.push(SearchEntry::construct(raw));
                    if raw_entries.len() > 2 {
                        break;
                    }
                }
                None => break,
            }
        }
        let _result = stream.result();
        unbind_with_timeout(&mut conn, deadline);
        if search_deadline_hit {
            tracing::warn!("LDAP search exceeded the total timeout; refusing login");
            return Ok(None);
        }
        let entry = match single_search_entry(raw_entries) {
            Ok(entry) => entry,
            Err(count) if count > 2 => {
                tracing::warn!("LDAP search returned more than 2 entries; refusing login");
                return Ok(None);
            }
            Err(count) => {
                tracing::warn!("LDAP search returned {count} entries; refusing login");
                return Ok(None);
            }
        };
        let SearchEntry { dn, attrs, .. } = entry;
        let email = attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("mail"))
            .and_then(|(_, v)| v.first())
            .cloned();
        let resolved_username = resolve_ldap_username(&c.user_search_filter, username, &attrs);
        let Some((user_dn, password)) = user_bind_target(&dn, password) else {
            tracing::warn!("LDAP entry has an empty DN or the password is empty; refusing login");
            return Ok(None);
        };

        // 3. Re-bind as the user to verify the password.
        let mut user_conn = self.connect(deadline)?;
        user_conn.with_timeout(remaining_timeout(deadline));
        if user_conn
            .simple_bind(user_dn, password)
            .map(|r| r.success())?
            .is_err()
        {
            unbind_with_timeout(&mut user_conn, deadline);
            return Ok(None);
        }
        unbind_with_timeout(&mut user_conn, deadline);
        if Instant::now() >= deadline {
            tracing::warn!("LDAP authentication exceeded the total timeout; refusing login");
            return Ok(None);
        }

        Ok(Some(LdapClaims {
            dn: dn.clone(),
            username: resolved_username,
            email,
        }))
    }

    /// Open a connection honouring LDAPS / StartTLS (`_build_server`).
    fn connect(&self, deadline: Instant) -> Result<LdapConn, ldap3::LdapError> {
        let c = &self.config;
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(CONNECT_TIMEOUT);
        let mut settings = LdapConnSettings::new().set_conn_timeout(timeout);
        if c.start_tls && !c.use_ldaps {
            settings = settings.set_starttls(true);
        }
        let url = if c.use_ldaps {
            to_ldaps(&c.server_url)
        } else {
            c.server_url.clone()
        };
        if ldap_scheme(&url).is_none() {
            let scheme = url
                .trim()
                .split_once("://")
                .map(|(scheme, _)| scheme.to_owned())
                .unwrap_or_default();
            return Err(ldap3::LdapError::UnknownScheme(scheme));
        }
        LdapConn::with_settings(settings, &url)
    }
}

/// Rewrite `ldap://` → `ldaps://` (idempotent for already-`ldaps://` URLs),
/// comparing the scheme without regard to case.
fn to_ldaps(url: &str) -> String {
    if let Some((scheme, rest)) = url.trim().split_once("://") {
        if scheme.eq_ignore_ascii_case("ldap") || scheme.eq_ignore_ascii_case("ldaps") {
            return format!("ldaps://{rest}");
        }
    }
    url.to_owned()
}

// ---------------------------------------------------------------------------
// User reconciliation (`users_service.upsert_ldap_user`)
// ---------------------------------------------------------------------------

/// Find or create a user from LDAP attributes (`upsert_ldap_user`): match on
/// `ldap_dn`, else a *bare* existing local user with the same `username`
/// adopts the DN, else create a read-only password-less account. Always bumps
/// `last_login_at`.
///
/// H-2: the username branch refuses accounts that are not bare read-only ones
/// (see [`super::oidc::auto_link_allowed`]) — a directory user whose username
/// collides with a local admin must never adopt it. The caller surfaces that
/// as 403.
pub async fn upsert_ldap_user(
    pool: &sqlx::PgPool,
    dn: &str,
    username: &str,
    email: Option<&str>,
) -> Result<User, super::oidc::ReconcileError> {
    use super::oidc::{auto_link_allowed, decide_reconcile, Reconcile};
    let by_dn = user::get_by_ldap_dn(pool, dn).await?;
    let by_username = if by_dn.is_none() {
        user::get_by_username(pool, username).await?
    } else {
        None
    };
    let user = match decide_reconcile(by_dn.as_ref(), by_username.as_ref()) {
        Reconcile::Reuse => {
            let existing = by_dn.expect("reuse implies a dn match");
            if !existing.is_active {
                return Err(super::oidc::ReconcileError::AccountDisabled);
            }
            existing
        }
        Reconcile::Link => {
            let existing = by_username.expect("link implies a username match");
            if !existing.is_active {
                return Err(super::oidc::ReconcileError::AccountDisabled);
            }
            if !auto_link_allowed(&existing) {
                return Err(super::oidc::ReconcileError::UsernameTaken);
            }
            user::set_ldap_dn(pool, existing.id, dn)
                .await?
                .ok_or(super::oidc::ReconcileError::UsernameTaken)?
        }
        Reconcile::Create => {
            user::create(
                pool,
                UserNew {
                    username: username.to_owned(),
                    email: email.map(str::to_owned),
                    password_hash: None,
                    ldap_dn: Some(dn.to_owned()),
                    role: UserRole::Readonly,
                    is_active: true,
                    ..UserNew::default()
                },
            )
            .await?
        }
    };
    user::touch_last_login(pool, user.id).await?;
    Ok(user)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// The real bind-search-bind wire protocol is not integration-tested here (an
// LDAP mock is heavy); these cover the security- and decision-critical pure
// logic. `upsert_ldap_user`'s mapping is covered by `decide_reconcile` below and
// by the DB-gated live tests in `routes::authapi`.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::oidc::{decide_reconcile, Reconcile};

    #[test]
    fn escape_filter_chars_neutralises_injection() {
        // The injection-sensitive characters are escaped.
        assert_eq!(escape_filter_chars("a*b"), r"a\2ab");
        assert_eq!(escape_filter_chars("a(b)c"), r"a\28b\29c");
        assert_eq!(escape_filter_chars(r"a\b"), r"a\5cb");
        assert_eq!(escape_filter_chars("a\0b"), r"a\00b");
        // A malicious filter wildcard/DN breakout attempt is inert.
        assert_eq!(escape_filter_chars("*)(uid=*"), r"\2a\29\28uid=\2a");
        // Printable ASCII passes through; high/control bytes are hex-escaped.
        assert_eq!(escape_filter_chars("alice"), "alice");
        assert_eq!(escape_filter_chars("a\nb"), r"a\0ab");
    }

    #[test]
    fn build_search_filter_substitutes_the_escaped_username() {
        let template = "(uid={username})";
        assert_eq!(build_search_filter(template, "alice"), "(uid=alice)");
        assert_eq!(
            build_search_filter(template, "a*)(uid=admin"),
            r"(uid=a\2a\29\28uid=admin)"
        );
    }

    #[test]
    fn enabled_requires_flag_server_and_base() {
        let mut c = LdapConfig {
            enabled: true,
            server_url: "ldap://d".into(),
            user_search_base: "ou=users,dc=x".into(),
            ..empty()
        };
        assert!(c.is_enabled());
        c.enabled = false;
        assert!(!c.is_enabled());
        c.enabled = true;
        c.server_url = String::new();
        assert!(!c.is_enabled());
        c.server_url = "ldap://d".into();
        c.user_search_base = String::new();
        assert!(!c.is_enabled());
    }

    #[test]
    fn fallback_only_after_local_failure_and_when_enabled() {
        assert!(ldap_fallback_needed(false, true), "local miss + enabled");
        assert!(!ldap_fallback_needed(true, true), "local hit wins");
        assert!(!ldap_fallback_needed(false, false), "disabled → no LDAP");
    }

    #[test]
    fn ldaps_url_rewrite() {
        assert_eq!(to_ldaps("ldap://d:389"), "ldaps://d:389");
        assert_eq!(to_ldaps("ldaps://d:636"), "ldaps://d:636");
    }

    #[test]
    fn ldaps_url_rewrite_is_case_insensitive_and_refuses_other_schemes() {
        assert_eq!(to_ldaps("LDAP://d:389"), "ldaps://d:389");
        assert_eq!(to_ldaps("Ldap://d:389"), "ldaps://d:389");
        assert_eq!(to_ldaps("LDAPS://d:636"), "ldaps://d:636");
        // An unrelated scheme is not silently turned into LDAPS.
        assert_eq!(to_ldaps("http://d:389"), "http://d:389");
    }

    #[test]
    fn search_must_return_exactly_one_entry() {
        assert_eq!(single_search_entry(vec![7]), Ok(7));
        assert_eq!(single_search_entry(Vec::<i32>::new()), Err(0));
        assert_eq!(
            single_search_entry(vec![1, 2]),
            Err(2),
            "multiple matches must be refused, not resolved to the first one"
        );
    }

    #[test]
    fn filter_requires_username_placeholder() {
        assert!(filter_has_username_placeholder("(uid={username})"));
        assert!(filter_has_username_placeholder(
            "(&(objectClass=person)(cn={username}))"
        ));
        assert!(
            !filter_has_username_placeholder("(uid=*)"),
            "a filter without {{username}} would match everyone"
        );
        assert!(!filter_has_username_placeholder(""));
    }

    #[test]
    fn username_comes_from_matching_filter_attribute() {
        let cn_alice = HashMap::from([("cn".to_owned(), vec!["Alice".to_owned()])]);
        assert_eq!(
            resolve_ldap_username("(cn={username})", "alice", &cn_alice),
            "Alice"
        );
        assert_eq!(
            resolve_ldap_username("(cn={username})", "ALICE", &cn_alice),
            "Alice"
        );
        // Attribute name lookup is case-insensitive too.
        let upper_key = HashMap::from([("CN".to_owned(), vec!["Alice".to_owned()])]);
        assert_eq!(
            resolve_ldap_username("(cn={username})", "alice", &upper_key),
            "Alice"
        );

        // Not unique, or not equal to the typed name, falls back to lowercased typed.
        let multi = HashMap::from([("cn".to_owned(), vec!["Alice".to_owned(), "Bob".to_owned()])]);
        assert_eq!(
            resolve_ldap_username("(cn={username})", "Alice", &multi),
            "alice"
        );
        let different = HashMap::from([("cn".to_owned(), vec!["Bob".to_owned()])]);
        assert_eq!(
            resolve_ldap_username("(cn={username})", "Alice", &different),
            "alice"
        );
        let other_attr = HashMap::from([("uid".to_owned(), vec!["Alice".to_owned()])]);
        assert_eq!(
            resolve_ldap_username("(cn={username})", "Alice", &other_attr),
            "alice",
            "only the attribute used by the filter is considered"
        );

        let sam = HashMap::from([("sAMAccountName".to_owned(), vec!["Carol".to_owned()])]);
        assert_eq!(
            resolve_ldap_username(
                "(&(objectClass=person)(sAMAccountName={username}))",
                "carol",
                &sam
            ),
            "Carol"
        );
    }

    #[test]
    fn empty_dn_or_password_is_refused_before_bind() {
        assert_eq!(user_bind_target("", "secret"), None);
        assert_eq!(user_bind_target("   ", "secret"), None);
        assert_eq!(user_bind_target("uid=alice,dc=x", ""), None);
        assert_eq!(
            user_bind_target("uid=alice,dc=x", "secret"),
            Some(("uid=alice,dc=x", "secret"))
        );
    }

    #[test]
    fn silent_server_times_out() {
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _server = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                thread::sleep(Duration::from_secs(10));
                drop(stream);
            }
        });
        let client = LdapClient::new(LdapConfig {
            enabled: true,
            server_url: format!("ldap://{addr}"),
            bind_dn: "cn=svc,dc=example".into(),
            bind_password: "service-secret".into(),
            user_search_base: "dc=example".into(),
            user_search_filter: "(uid={username})".into(),
            start_tls: false,
            use_ldaps: false,
        });
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(client.authenticate("alice", "user-secret"));
        });
        let result = rx.recv_timeout(Duration::from_secs(8));
        assert_eq!(
            result,
            Ok(None),
            "an LDAP server that accepts and never answers must not hang a thread"
        );
    }

    #[test]
    fn reconcile_mapping_for_ldap_matches_username_then_create() {
        let found = sample();
        assert_eq!(
            decide_reconcile(Some(&found), Some(&found)),
            Reconcile::Reuse,
            "dn match reuses the account"
        );
        assert_eq!(
            decide_reconcile(None, Some(&found)),
            Reconcile::Link,
            "username match adopts the DN"
        );
        assert_eq!(decide_reconcile(None, None), Reconcile::Create);
    }

    #[test]
    fn bind_password_never_appears_in_debug() {
        let c = LdapConfig {
            bind_password: "super-secret-bind".into(),
            ..empty()
        };
        assert!(!format!("{c:?}").contains("super-secret-bind"));
    }

    fn empty() -> LdapConfig {
        LdapConfig {
            enabled: false,
            server_url: String::new(),
            bind_dn: String::new(),
            bind_password: String::new(),
            user_search_base: String::new(),
            user_search_filter: String::new(),
            start_tls: false,
            use_ldaps: false,
        }
    }

    fn sample() -> User {
        User {
            id: uuid::Uuid::new_v4(),
            username: "alice".into(),
            email: Some("alice@example.com".into()),
            password_hash: None,
            oidc_subject: None,
            ldap_dn: None,
            role: UserRole::Readonly,
            is_active: true,
            session_epoch: 0,
            credential_epoch: 0,
            last_login_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            totp_secret_enc: None,
            totp_enabled: false,
            totp_confirmed_at: None,
            totp_last_step: None,
        }
    }
}
