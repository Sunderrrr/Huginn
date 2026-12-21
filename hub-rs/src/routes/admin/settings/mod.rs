//! `GET/PUT /api/settings` — port of `hub/app/api/routes/settings.py`.
//!
//! The settings row is the single source of truth for fleet configuration.
//! Reads are visible to any authenticated principal, but non-admins only see
//! the fleet fields; SSO/LDAP/notification config (and every secret) is
//! admin-only. Writes are admin-only, audited (`settings_update`, secrets
//! masked as `"***"`) and validated exactly like the Python handler:
//!
//! * `allowed_release_domains` entries must pass [`validate_release_domain`]
//!   (SSRF guard — 400 on failure),
//! * `webauthn_rp_id` must be a registrable domain per
//!   [`is_registrable_domain`] (never a bare IP or `localhost`).

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use std::net::SocketAddr;

use super::{
    audit_record, authenticate, enforce_body_size, json_body, peer_addr, py_repr, AdminState,
    RouteError,
};

#[cfg(test)]
pub(super) use self::schemas::setting_row;
use self::schemas::{values_from, SettingsOut, SettingsPublicOut, SettingsUpdate};

// ---------------------------------------------------------------------------
// Submodules — wire schemas and row mapping
// ---------------------------------------------------------------------------

mod schemas;

// ---------------------------------------------------------------------------
// Validations ported from the Python hub
// ---------------------------------------------------------------------------

/// `services/webauthn.py:_is_registrable_domain` — `rp_id` must be a domain
/// (with a dot), never a bare IP or `localhost`. Binding passkeys to an IP
/// literal is invalid per spec and can't be relied on.
pub fn is_registrable_domain(rp_id: &str) -> bool {
    if rp_id.parse::<std::net::IpAddr>().is_ok() {
        return false; // bare IP
    }
    rp_id.contains('.') && rp_id != "localhost"
}

/// `services/versioning.py:validate_release_domain` — reject allow-list entries
/// that are unsafe. Private/LAN IPs are allowed for self-hosted deployments,
/// but loopback, link-local (cloud metadata) and the unspecified address are
/// always rejected, as are `localhost`/`.local`/`.internal` names.
pub fn validate_release_domain(domain: &str) -> Result<(), String> {
    let host = domain.trim().to_lowercase();
    if host.is_empty() || host.contains('/') || host.contains(':') {
        return Err(format!("invalid release domain: {}", py_repr(domain)));
    }
    if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
        return Err(format!("release domain not allowed: {}", py_repr(domain)));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let bad = match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    // fe80::/10 (IpAddr::is_link_local is not stable yet)
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if bad {
            return Err(format!(
                "release domain not allowed (loopback/link-local): {}",
                py_repr(domain)
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// The `/api/settings` router (prefix included).
pub fn routes() -> Router<AdminState> {
    Router::new()
        .route("/api/settings", get(get_settings_endpoint))
        .route("/api/settings", put(update_settings_endpoint))
}

/// `GET /api/settings` — the fleet configuration; non-admins get only the
/// fleet fields.
async fn get_settings_endpoint(
    State(state): State<AdminState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Response, RouteError> {
    enforce_body_size(&headers, state.global_body_cap())?;
    let caller = authenticate(&state, &headers, peer_addr(peer)).await?;
    let row = state.store.get_settings().await?;
    let Some(row) = row else {
        return Err(RouteError::not_found("settings not initialized"));
    };
    let full = SettingsOut::from_row(&row);
    if caller.principal.is_admin() {
        Ok(Json(full).into_response())
    } else {
        Ok(Json(SettingsPublicOut::from(&full)).into_response())
    }
}

/// `PUT /api/settings` — apply the non-null fields (admin only, audited).
async fn update_settings_endpoint(
    State(state): State<AdminState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: Result<Json<SettingsUpdate>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, RouteError> {
    enforce_body_size(&headers, state.global_body_cap())?;
    let caller = authenticate(&state, &headers, peer_addr(peer)).await?;
    caller.require_admin()?;
    let body = json_body(body)?;
    body.validate()?;

    let row = state.store.get_settings().await?;
    let Some(row) = row else {
        return Err(RouteError::not_found("settings not initialized"));
    };
    let mut values = values_from(&row);

    // Guard the SSRF allowlist: no IP literals / internal hostnames.
    if let Some(domains) = &body.allowed_release_domains {
        for domain in domains {
            validate_release_domain(domain).map_err(RouteError::bad_request)?;
        }
        values.allowed_release_domains = serde_json::json!(domains);
    }
    // `webauthn_rp_id` must be a registrable domain, never an IP/localhost.
    // The Python hub raises this from `webauthn_service.rp_config` when the
    // WebAuthn flow is used (400, `str(exc)`); rejecting it at write time keeps
    // the failure identical but immediate.
    if let Some(rp_id) = &body.webauthn_rp_id {
        if !is_registrable_domain(rp_id) {
            return Err(RouteError::bad_request(
                "webauthn_rp_id must be a registrable domain, not an IP",
            ));
        }
        values.webauthn_rp_id = rp_id.clone();
    }

    if let Some(v) = &body.target_worker_version {
        values.target_worker_version = v.clone();
    }
    if let Some(v) = &body.target_release_repo {
        values.target_release_repo = v.clone();
    }
    if let Some(v) = body.auto_update_enabled {
        values.auto_update_enabled = v;
    }
    if let Some(v) = body.require_admin_mfa {
        values.require_admin_mfa = v;
    }
    if let Some(v) = body.allow_password_login {
        values.allow_password_login = v;
    }
    if let Some(v) = &body.webauthn_rp_name {
        values.webauthn_rp_name = v.clone();
    }
    if let Some(v) = &body.webauthn_origin {
        values.webauthn_origin = v.clone();
    }
    if let Some(v) = body.oidc_enabled {
        values.oidc_enabled = v;
    }
    if let Some(v) = &body.oidc_provider_name {
        values.oidc_provider_name = v.clone();
    }
    if let Some(v) = &body.oidc_issuer {
        values.oidc_issuer = v.clone();
    }
    if let Some(v) = &body.oidc_client_id {
        values.oidc_client_id = v.clone();
    }
    if let Some(v) = &body.oidc_client_secret {
        values.oidc_client_secret = Some(v.clone());
    }
    if let Some(v) = &body.oidc_redirect_url {
        values.oidc_redirect_url = v.clone();
    }
    if let Some(v) = &body.oidc_post_login_redirect {
        values.oidc_post_login_redirect = v.clone();
    }
    if let Some(v) = body.ldap_enabled {
        values.ldap_enabled = v;
    }
    if let Some(v) = &body.ldap_server_url {
        values.ldap_server_url = v.clone();
    }
    if let Some(v) = &body.ldap_bind_dn {
        values.ldap_bind_dn = v.clone();
    }
    if let Some(v) = &body.ldap_bind_password {
        values.ldap_bind_password = Some(v.clone());
    }
    if let Some(v) = &body.ldap_user_search_base {
        values.ldap_user_search_base = v.clone();
    }
    if let Some(v) = &body.ldap_user_search_filter {
        values.ldap_user_search_filter = v.clone();
    }
    if let Some(v) = body.ldap_start_tls {
        values.ldap_start_tls = v;
    }
    if let Some(v) = body.ldap_use_ldaps {
        values.ldap_use_ldaps = v;
    }
    if let Some(v) = body.notifications_enabled {
        values.notifications_enabled = v;
    }
    if let Some(v) = &body.discord_webhook_url {
        values.discord_webhook_url = Some(v.clone());
    }
    if let Some(v) = &body.generic_webhook_url {
        values.generic_webhook_url = Some(v.clone());
    }
    if let Some(v) = body.notify_vm_offline {
        values.notify_vm_offline = v;
    }
    if let Some(v) = body.notify_vm_recovered {
        values.notify_vm_recovered = v;
    }
    if let Some(v) = body.notify_task_failure {
        values.notify_task_failure = v;
    }
    if let Some(v) = body.backup_s3_enabled {
        values.backup_s3_enabled = v;
    }
    if let Some(v) = &body.backup_s3_endpoint {
        values.backup_s3_endpoint = v.clone();
    }
    if let Some(v) = &body.backup_s3_region {
        values.backup_s3_region = v.clone();
    }
    if let Some(v) = &body.backup_s3_bucket {
        values.backup_s3_bucket = v.clone();
    }
    if let Some(v) = &body.backup_s3_prefix {
        values.backup_s3_prefix = v.clone();
    }
    if let Some(v) = &body.backup_s3_access_key {
        values.backup_s3_access_key = v.clone();
    }
    // Write-only secret (like `ldap_bind_password`): a new value replaces the
    // stored one; an absent/null value leaves it untouched.
    if let Some(v) = &body.backup_s3_secret_key {
        values.backup_s3_secret_key = Some(v.clone());
    }
    if let Some(v) = body.backup_s3_retention_days {
        values.backup_s3_retention_days = v;
    }
    if let Some(v) = &body.backup_age_recipient {
        values.backup_age_recipient = v.trim().to_owned();
    }
    if let Some(v) = body.backup_allow_unencrypted {
        values.backup_allow_unencrypted = v;
    }
    // Post-parity fleet fields: the enrollment install URL (0003) and the
    // pinned browser engine release (0005). Validated by `body.validate()`.
    if let Some(v) = &body.enrollment_base_url {
        values.enrollment_base_url = v.clone();
    }
    if let Some(v) = &body.browser_engine_version {
        values.browser_engine_version = v.clone();
    }
    if let Some(v) = &body.browser_engine_sha256_amd64 {
        values.browser_engine_sha256_amd64 = v.clone();
    }
    if let Some(v) = &body.browser_engine_sha256_arm64 {
        values.browser_engine_sha256_arm64 = v.clone();
    }
    // Auto-update settings (migrations/0006).
    if let Some(v) = body.browser_engine_auto_update {
        values.browser_engine_auto_update = v;
    }
    if let Some(v) = &body.browser_engine_check_time {
        values.browser_engine_check_time = v.clone();
    }
    // Validate the final LDAP state too: enabling LDAP with an inherited empty
    // filter (or saving an already-bad stored filter) must be refused.
    if (values.ldap_enabled || !values.ldap_user_search_filter.is_empty())
        && !crate::services::ldap::filter_has_username_placeholder(&values.ldap_user_search_filter)
    {
        return Err(RouteError::unprocessable_entity(
            "ldap_user_search_filter must contain {username}",
        ));
    }
    // `row.updated_by = principal.user.id` when a real user is behind it.
    values.updated_by = caller.principal.user.as_ref().map(|u| u.id);
    // Never write secrets into the audit log.
    let detail = body.audit_detail();

    let updated = state.store.save_settings(values).await?;
    audit_record(&state, &caller, "settings_update", detail).await?;
    Ok(Json(SettingsOut::from_row(&updated)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use serde_json::json;

    use super::super::router;
    use super::super::testing::*;
    use super::*;
    use crate::models::user::User;
    use crate::models::{ActorType, UserRole};

    fn setup() -> (Arc<MockStore>, AdminState, User) {
        let store = Arc::new(MockStore::default());
        seed_settings(&store);
        let state = test_state(store.clone());
        let admin = seed_user(&store, make_user("admin", UserRole::Admin));
        (store, state, admin)
    }

    #[test]
    fn registrable_domain_matches_python() {
        // Bare IPs are never registrable domains.
        assert!(!is_registrable_domain("127.0.0.1"));
        assert!(!is_registrable_domain("10.0.0.1"));
        assert!(!is_registrable_domain("::1"));
        assert!(!is_registrable_domain("203.0.113.7"));
        // "localhost" without a dot is rejected too.
        assert!(!is_registrable_domain("localhost"));
        assert!(!is_registrable_domain("myhost"));
        assert!(!is_registrable_domain(""));
        // A real domain passes.
        assert!(is_registrable_domain("huginn.example.com"));
        assert!(is_registrable_domain("example.com"));
    }

    #[test]
    fn release_domain_guard_matches_python() {
        assert!(validate_release_domain("github.com").is_ok());
        assert!(validate_release_domain("objects.githubusercontent.com").is_ok());
        // Private/LAN IPs stay allowed for self-hosted deployments.
        assert!(validate_release_domain("172.16.0.2").is_ok());
        assert!(validate_release_domain("10.1.2.3").is_ok());
        // Loopback / link-local / unspecified / multicast are always rejected.
        assert_eq!(
            validate_release_domain("127.0.0.1").unwrap_err(),
            "release domain not allowed (loopback/link-local): '127.0.0.1'"
        );
        assert_eq!(
            validate_release_domain("169.254.169.254").unwrap_err(),
            "release domain not allowed (loopback/link-local): '169.254.169.254'"
        );
        assert_eq!(
            validate_release_domain("0.0.0.0").unwrap_err(),
            "release domain not allowed (loopback/link-local): '0.0.0.0'"
        );
        // Internal names and malformed entries.
        assert_eq!(
            validate_release_domain("localhost").unwrap_err(),
            "release domain not allowed: 'localhost'"
        );
        assert_eq!(
            validate_release_domain("hub.local").unwrap_err(),
            "release domain not allowed: 'hub.local'"
        );
        assert_eq!(
            validate_release_domain("hub.internal").unwrap_err(),
            "release domain not allowed: 'hub.internal'"
        );
        assert_eq!(
            validate_release_domain("evil.com/repo").unwrap_err(),
            "invalid release domain: 'evil.com/repo'"
        );
        assert_eq!(
            validate_release_domain("").unwrap_err(),
            "invalid release domain: ''"
        );
        assert_eq!(
            validate_release_domain("https://evil.com").unwrap_err(),
            "invalid release domain: 'https://evil.com'"
        );
    }

    #[tokio::test]
    async fn get_settings_hides_secrets_and_fleet_fields_only_for_non_admins() {
        let (store, state, admin) = setup();
        let app = router(state.clone());

        // Admin: the full shape…
        let request = json_request_with(
            "GET",
            "/api/settings",
            serde_json::Value::Null,
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["target_worker_version"], json!(""));
        assert_eq!(body["oidc_provider_name"], json!("SSO"));
        assert_eq!(body["webauthn_rp_name"], json!("Huginn"));
        assert_eq!(body["notify_vm_offline"], json!(true));
        // …and never the secrets, even for admins.
        assert!(body.get("ldap_bind_password").is_none());
        assert!(body.get("oidc_client_secret").is_none());

        // Non-admin: only the fleet fields.
        let ro = seed_user(&store, make_user("ro", UserRole::Readonly));
        let app = router(state.clone());
        let request = json_request_with(
            "GET",
            "/api/settings",
            serde_json::Value::Null,
            &[("authorization", format!("Bearer {}", bearer(&state, &ro)))],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        // Exactly the five `public_keys` of the Python handler (key order is
        // not semantically meaningful — the parity harness sorts keys).
        let mut keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "allowed_release_domains",
                "auto_update_enabled",
                "target_release_repo",
                "target_worker_version",
                "updated_at",
            ]
        );
    }

    #[tokio::test]
    async fn get_settings_exposes_the_browser_engine_proposal_to_admins_only() {
        let (store, state, admin) = setup();
        {
            let mut db = store.db.lock().unwrap();
            let row = db.settings.as_mut().expect("seeded settings");
            row.browser_engine_version = "v0.2.4".into();
            row.browser_engine_sha256_amd64 = "a".repeat(64);
            row.browser_engine_sha256_arm64 = "b".repeat(64);
            row.browser_engine_proposal_version = "v0.2.5".into();
            row.browser_engine_proposal_sha256_amd64 = "c".repeat(64);
            row.browser_engine_proposal_sha256_arm64 = "d".repeat(64);
            row.browser_engine_proposal_at = Some(chrono::Utc::now());
            row.browser_engine_proposal_digest_changed = true;
        }
        let app = router(state.clone());
        let request = json_request_with(
            "GET",
            "/api/settings",
            serde_json::Value::Null,
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["browser_engine_version"], json!("v0.2.4"));
        assert_eq!(body["browser_engine_proposal_version"], json!("v0.2.5"));
        assert_eq!(
            body["browser_engine_proposal_sha256_amd64"],
            json!("c".repeat(64))
        );
        assert_eq!(
            body["browser_engine_proposal_sha256_arm64"],
            json!("d".repeat(64))
        );
        assert!(body["browser_engine_proposal_at"].is_string());
        assert_eq!(body["browser_engine_proposal_digest_changed"], json!(true));
    }

    #[tokio::test]
    async fn put_settings_validates_webauthn_rp_id() {
        let (_store, state, admin) = setup();
        for rp_id in ["127.0.0.1", "192.168.1.10", "::1", "localhost", "myhost"] {
            let app = router(state.clone());
            let request = json_request_with(
                "PUT",
                "/api/settings",
                json!({"webauthn_rp_id": rp_id}),
                &[(
                    "authorization",
                    format!("Bearer {}", bearer(&state, &admin)),
                )],
            );
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "rp_id={rp_id}");
            assert_eq!(
                body_json(response).await,
                json!({"detail": "webauthn_rp_id must be a registrable domain, not an IP"})
            );
        }

        // A registrable domain is accepted and persisted.
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({"webauthn_rp_id": "huginn.example.com", "webauthn_rp_name": "Fleet"}),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["webauthn_rp_id"], json!("huginn.example.com"));
        assert_eq!(body["webauthn_rp_name"], json!("Fleet"));
    }

    #[tokio::test]
    async fn put_settings_rejects_unsafe_release_domains() {
        let (_store, state, admin) = setup();
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({"allowed_release_domains": ["github.com", "localhost"]}),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "release domain not allowed: 'localhost'"})
        );
    }

    #[test]
    fn update_validate_gates_the_post_parity_fleet_fields() {
        let with =
            |enrollment: Option<&str>, version: Option<&str>, sha: Option<&str>| SettingsUpdate {
                enrollment_base_url: enrollment.map(str::to_owned),
                browser_engine_version: version.map(str::to_owned),
                browser_engine_sha256_amd64: sha.map(str::to_owned),
                ..SettingsUpdate::default()
            };
        // Empty = dashboard origin; absolute http(s):// is allowed.
        assert!(with(Some(""), None, None).validate().is_ok());
        assert!(with(Some("https://192.0.2.1"), None, None)
            .validate()
            .is_ok());
        assert!(with(Some("http://example.com"), None, None)
            .validate()
            .is_ok());
        for bad in ["ftp://x", "javascript:alert(1)", "huginn.lan", "//x"] {
            assert!(
                with(Some(bad), None, None).validate().is_err(),
                "{bad} must be refused"
            );
        }
        // The engine pin: v-tag on both write paths (settings + task).
        assert!(with(None, Some("v0.2.4"), None).validate().is_ok());
        assert!(with(None, Some("v0.3.0-rc1"), None).validate().is_ok());
        for bad in ["0.2.4", "v0.2.4/evil", "latest", "v0.2.4 ../x"] {
            assert!(
                with(None, Some(bad), None).validate().is_err(),
                "{bad} must be refused"
            );
        }
        // The SHA-256 pins: 64 hex characters exactly.
        assert!(with(None, None, Some(&"a".repeat(64))).validate().is_ok());
        for bad in ["abc", &"z".repeat(64), &"a".repeat(63)] {
            assert!(
                with(None, None, Some(bad)).validate().is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[tokio::test]
    async fn put_settings_applies_the_post_parity_fleet_fields() {
        let (store, state, admin) = setup();
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({
                "enrollment_base_url": "https://192.0.2.1",
                "browser_engine_version": "v0.2.5",
                "browser_engine_sha256_amd64": "a".repeat(64),
            }),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let out = body_json(response).await;
        assert_eq!(out["enrollment_base_url"], "https://192.0.2.1");
        assert_eq!(out["browser_engine_version"], "v0.2.5");
        assert_eq!(out["browser_engine_sha256_amd64"], "a".repeat(64));
        // Persisted through SettingValues → save_settings (setting_row keeps
        // every field; the real upsert is covered by the live round-trip test
        // in models::setting).
        let db = store.db.lock().unwrap();
        let row = db.settings.as_ref().expect("saved settings");
        assert_eq!(row.enrollment_base_url, "https://192.0.2.1");
        assert_eq!(row.browser_engine_version, "v0.2.5");
        assert_eq!(row.browser_engine_sha256_amd64, "a".repeat(64));
    }

    #[tokio::test]
    async fn put_settings_masks_secrets_in_the_audit_log() {
        let (store, state, admin) = setup();
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({
                "ldap_bind_password": "s3cret",
                "oidc_client_secret": "s3cret",
                "ldap_enabled": true,
                "ldap_user_search_filter": "(uid={username})",
            }),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let db = store.db.lock().unwrap();
        let entry = db.audit.last().unwrap();
        assert_eq!(entry.event_type, "settings_update");
        assert_eq!(entry.actor_type, ActorType::User);
        assert_eq!(entry.actor_id, admin.id.to_string());
        assert_eq!(entry.detail["ldap_bind_password"], json!("***"));
        assert_eq!(entry.detail["oidc_client_secret"], json!("***"));
        assert_eq!(entry.detail["ldap_enabled"], json!(true));
    }

    #[tokio::test]
    async fn put_settings_masks_webhook_urls_in_the_audit_log() {
        let (store, state, admin) = setup();
        let discord_url = "https://discord.com/api/webhooks/123456/discord-token-secret";
        let generic_url = "https://hooks.example.com/services/generic-token-secret";
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({
                "discord_webhook_url": discord_url,
                "generic_webhook_url": generic_url,
            }),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        {
            let db = store.db.lock().unwrap();
            let entry = db.audit.last().unwrap();
            assert_eq!(entry.event_type, "settings_update");
            assert_eq!(entry.detail["discord_webhook_url"], json!("***"));
            assert_eq!(entry.detail["generic_webhook_url"], json!("***"));
            let rendered = serde_json::to_string(entry).unwrap();
            assert!(!rendered.contains("discord-token-secret"), "{rendered}");
            assert!(!rendered.contains("generic-token-secret"), "{rendered}");
            // The real URLs are still what gets stored.
            let row = db.settings.as_ref().expect("saved settings");
            assert_eq!(row.discord_webhook_url.as_deref(), Some(discord_url));
            assert_eq!(row.generic_webhook_url.as_deref(), Some(generic_url));
        }

        // Clearing a webhook logs the empty value, and absent fields stay absent.
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({"discord_webhook_url": ""}),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let db = store.db.lock().unwrap();
        let entry = db.audit.last().unwrap();
        assert_eq!(entry.detail["discord_webhook_url"], json!(""));
        assert!(entry.detail.get("generic_webhook_url").is_none());
        let row = db.settings.as_ref().expect("saved settings");
        assert_eq!(row.discord_webhook_url.as_deref(), Some(""));
    }

    #[tokio::test]
    async fn put_settings_rejects_ldap_filter_without_username_placeholder() {
        let (store, state, admin) = setup();
        let auth = format!("Bearer {}", bearer(&state, &admin));
        for bad in ["(uid=*)", "(&(objectClass=person)(cn=alice))"] {
            let app = router(state.clone());
            let request = json_request_with(
                "PUT",
                "/api/settings",
                json!({"ldap_user_search_filter": bad}),
                &[("authorization", auth.clone())],
            );
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "filter={bad:?}"
            );
        }
        assert!(
            store.db.lock().unwrap().audit.is_empty(),
            "a refused setting must not be audited as updated"
        );

        // A working filter keeps working, and an empty filter stays allowed
        // while LDAP is disabled (the dashboard sends it on every save).
        for good in ["(cn={username})", ""] {
            let app = router(state.clone());
            let request = json_request_with(
                "PUT",
                "/api/settings",
                json!({"ldap_user_search_filter": good}),
                &[("authorization", auth.clone())],
            );
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "filter={good:?} must keep working"
            );
        }

        // Enabling LDAP with an empty filter is refused too.
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({"ldap_enabled": true}),
            &[("authorization", auth)],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn put_settings_is_admin_only() {
        let (store, state, admin) = setup();
        let ro = seed_user(&store, make_user("ro", UserRole::Readonly));
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({"target_worker_version": "v9"}),
            &[("authorization", format!("Bearer {}", bearer(&state, &ro)))],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "admin role required"})
        );

        // Nothing was written.
        assert_eq!(store.db.lock().unwrap().audit.len(), 0);
        let _ = admin;
    }

    #[tokio::test]
    async fn put_settings_treats_backup_s3_secret_key_as_write_only() {
        let (store, state, admin) = setup();
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({
                "backup_s3_enabled": true,
                "backup_s3_endpoint": "https://minio.example.com",
                "backup_s3_region": "eu-west-1",
                "backup_s3_bucket": "huginn-backups",
                "backup_s3_prefix": "db",
                "backup_s3_access_key": "AKIDEXAMPLE",
                "backup_s3_secret_key": "super-secret-value",
                "backup_s3_retention_days": 14,
            }),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        // The secret is stored but never serialized back — only a boolean.
        assert!(body.get("backup_s3_secret_key").is_none());
        assert_eq!(body["backup_s3_secret_key_configured"], json!(true));
        assert_eq!(body["backup_s3_enabled"], json!(true));
        assert_eq!(
            body["backup_s3_endpoint"],
            json!("https://minio.example.com")
        );
        assert_eq!(body["backup_s3_bucket"], json!("huginn-backups"));
        assert_eq!(body["backup_s3_prefix"], json!("db"));
        assert_eq!(body["backup_s3_retention_days"], json!(14));

        // GET /api/settings never leaks it either (admin view included).
        let app = router(state.clone());
        let request = json_request_with(
            "GET",
            "/api/settings",
            serde_json::Value::Null,
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        let body = body_json(response).await;
        let rendered = serde_json::to_string(&body).unwrap();
        assert!(!rendered.contains("super-secret-value"), "{rendered}");
        assert!(body.get("backup_s3_secret_key").is_none());
        assert_eq!(body["backup_s3_secret_key_configured"], json!(true));

        // Audit masks the value like the other secrets.
        let db = store.db.lock().unwrap();
        let entry = db.audit.last().unwrap();
        assert_eq!(entry.event_type, "settings_update");
        assert_eq!(entry.detail["backup_s3_secret_key"], json!("***"));
        assert_eq!(entry.detail["backup_s3_enabled"], json!(true));
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn put_settings_validates_backup_age_recipient_and_hides_private_keys() {
        let (store, state, admin) = setup();
        let auth = format!("Bearer {}", bearer(&state, &admin));

        // Defaults are visible to admins.
        let app = router(state.clone());
        let request = json_request_with(
            "GET",
            "/api/settings",
            serde_json::Value::Null,
            &[("authorization", auth.clone())],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        let body = body_json(response).await;
        assert_eq!(body["backup_age_recipient"], json!(""));
        assert_eq!(body["backup_allow_unencrypted"], json!(false));

        // Invalid recipient → 400, clear message without echoing the value.
        for bad in ["not-a-key", "age1invalid"] {
            let app = router(state.clone());
            let request = json_request_with(
                "PUT",
                "/api/settings",
                json!({"backup_age_recipient": bad}),
                &[("authorization", auth.clone())],
            );
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
            let body = body_json(response).await;
            let rendered = serde_json::to_string(&body).unwrap();
            assert!(rendered.contains("backup_age_recipient"), "{rendered}");
            assert!(!rendered.contains(bad), "{rendered}");
        }
        assert!(store.db.lock().unwrap().audit.is_empty());

        // A private key is refused with its own message and never persisted,
        // audited or reflected back.
        use age::secrecy::ExposeSecret;

        let secret = age::x25519::Identity::generate()
            .to_string()
            .expose_secret()
            .to_owned();
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({"backup_age_recipient": secret.as_str()}),
            &[("authorization", auth.clone())],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        let rendered = serde_json::to_string(&body).unwrap();
        assert!(rendered.to_lowercase().contains("private"), "{rendered}");
        assert!(!rendered.contains(&secret), "{rendered}");
        assert!(store.db.lock().unwrap().audit.is_empty());
    }

    #[tokio::test]
    async fn put_settings_persists_backup_encryption_fields() {
        let (store, state, admin) = setup();
        let recipient = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({
                "backup_age_recipient": recipient,
                "backup_allow_unencrypted": true,
            }),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["backup_age_recipient"], json!(recipient));
        assert_eq!(body["backup_allow_unencrypted"], json!(true));

        // GET returns them for an admin.
        let app = router(state.clone());
        let request = json_request_with(
            "GET",
            "/api/settings",
            serde_json::Value::Null,
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        let body = body_json(response).await;
        assert_eq!(body["backup_age_recipient"], json!(recipient));
        assert_eq!(body["backup_allow_unencrypted"], json!(true));

        let db = store.db.lock().unwrap();
        let entry = db.audit.last().unwrap();
        assert_eq!(entry.detail["backup_age_recipient"], json!(recipient));
        assert_eq!(entry.detail["backup_allow_unencrypted"], json!(true));
    }

    #[tokio::test]
    async fn put_settings_validates_backup_retention_days() {
        let (_store, state, admin) = setup();
        for days in [-1, 3651] {
            let app = router(state.clone());
            let request = json_request_with(
                "PUT",
                "/api/settings",
                json!({"backup_s3_retention_days": days}),
                &[(
                    "authorization",
                    format!("Bearer {}", bearer(&state, &admin)),
                )],
            );
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "days={days}"
            );
        }
        // 0 means "keep forever" and is accepted.
        let app = router(state.clone());
        let request = json_request_with(
            "PUT",
            "/api/settings",
            json!({"backup_s3_retention_days": 0}),
            &[(
                "authorization",
                format!("Bearer {}", bearer(&state, &admin)),
            )],
        );
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
