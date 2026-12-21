//! Full WebAuthn ceremonies against a live PostgreSQL: the payloads are
//! fabricated but cryptographically valid (real COSE keys, real
//! signatures), so attestation/assertion verification runs for real.
//! Skipped unless `HUGINN_TEST_DATABASE_URL` is set — `cargo test` stays
//! green without a database, like `db.rs`/`models::live_tests`.
//!
//! Not covered here (documented in the handover report): a real browser
//! driving `navigator.credentials.*`, and the `tpm`/`apple`/`android-*`
//! attestation formats which are rejected by design.
use super::*;
use crate::config::Config;
use crate::models::user::UserNew;
use crate::services::webauthn::b64u_decode;
use crate::services::webauthn::test_support::{
    attestation_object, auth_data_bytes, authentication_credential, client_data_json,
    registration_credential, FabricatedKey, ORIGIN, RP_ID,
};
use axum::body::Body;
use axum::http::StatusCode;
use ciborium::value::Value;
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

/// UP|UV|AT — the flags a real passkey asserts during registration.
const REG_FLAGS: u8 = 0x45;
/// UP|UV — the flags a real passkey asserts during login.
const AUTH_FLAGS: u8 = 0x05;

fn wa_config() -> Config {
    Config {
        webauthn_rp_id: RP_ID.into(),
        webauthn_rp_name: "Huginn".into(),
        webauthn_origin: ORIGIN.into(),
        webauthn_user_verification: "preferred".into(),
        ..Config::default()
    }
}

async fn fresh_state(config: Config) -> Option<(AuthState, tokio::sync::MutexGuard<'static, ()>)> {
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
    Some((AuthState::new(pool, config), guard))
}

async fn make_user(state: &AuthState, username: &str) -> Uuid {
    crate::models::user::create(
        &state.pool,
        UserNew {
            username: username.into(),
            password_hash: Some(crate::security::hash_password("correct horse battery").unwrap()),
            role: crate::models::enums::UserRole::Readonly,
            is_active: true,
            ..UserNew::default()
        },
    )
    .await
    .unwrap()
    .id
}

fn request(
    method: &str,
    uri: &str,
    body: serde_json::Value,
    token: Option<&str>,
) -> axum::http::Request<Body> {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    if !body.is_null() {
        builder = builder.header("content-type", "application/json");
    }
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder
        .body(Body::from(if body.is_null() {
            String::new()
        } else {
            body.to_string()
        }))
        .unwrap()
}

async fn send(
    state: &AuthState,
    request: axum::http::Request<Body>,
) -> (StatusCode, serde_json::Value) {
    let response = crate::routes::authapi::router(state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let bytes = Body::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(json!(null));
    (status, body)
}

/// A registration payload bound to `challenge`, like a real authenticator.
fn make_attestation(
    key: &FabricatedKey,
    challenge: &[u8],
    credential_id: &[u8],
    counter: u32,
) -> serde_json::Value {
    let aaguid = [0x22u8; 16];
    let auth_data = auth_data_bytes(
        RP_ID,
        REG_FLAGS,
        counter,
        Some((&aaguid, credential_id, key.cose())),
    );
    let cdj = client_data_json("webauthn.create", challenge, ORIGIN);
    let att = attestation_object("none", Value::Map(Vec::new()), &auth_data);
    registration_credential(credential_id, &cdj, &att, Some(json!(["internal"])))
}

/// An assertion bound to `challenge`, signed like a real authenticator.
fn make_assertion(
    key: &FabricatedKey,
    challenge: &[u8],
    credential_id: &[u8],
    counter: u32,
) -> serde_json::Value {
    let auth_data = auth_data_bytes(RP_ID, AUTH_FLAGS, counter, None);
    let cdj = client_data_json("webauthn.get", challenge, ORIGIN);
    let mut signature_base = auth_data.clone();
    signature_base.extend_from_slice(&client_data_hash(&cdj));
    let signature = key.sign(&signature_base);
    authentication_credential(credential_id, &cdj, &auth_data, &signature)
}

fn challenge_bytes(options: &serde_json::Value) -> Vec<u8> {
    b64u_decode(options["challenge"].as_str().unwrap()).unwrap()
}

fn client_data_hash(cdj: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(cdj).to_vec()
}

#[tokio::test]
async fn webauthn_register_and_login_ceremonies_end_to_end() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let user_id = make_user(&state, "pk-user").await;
    let token = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let auth = Some(token.as_str());
    let key = FabricatedKey::es256();
    let credential_id = b"live-test-credential-id-32byte";

    // --- register/begin: options mirror py_webauthn byte for byte.
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            auth,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    assert_eq!(options["rp"], json!({"name": "Huginn", "id": RP_ID}));
    assert_eq!(
        options["user"]["id"],
        json!(crate::services::webauthn::b64u_encode(
            user_id.to_string().as_bytes()
        ))
    );
    assert_eq!(
        options["pubKeyCredParams"],
        json!([
            {"type": "public-key", "alg": -8},
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -257}
        ])
    );
    assert_eq!(options["timeout"], json!(60000));
    assert_eq!(
        options["authenticatorSelection"],
        json!({"residentKey": "preferred", "requireResidentKey": false, "userVerification": "preferred"})
    );
    assert_eq!(options["attestation"], json!("none"));

    // --- register/finish with a fabricated-but-valid attestation.
    let challenge = challenge_bytes(&options);
    let credential = make_attestation(&key, &challenge, credential_id, 0);
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({"name": "Test Key", "credential": credential, "password": "correct horse battery"}),
            auth,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], json!("Test Key"));
    assert!(body["id"].is_string());
    assert!(
        body.get("access_token").is_none(),
        "no login outside setup flow"
    );

    // --- challenge reuse is rejected (single-use claim in SQL).
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({
                "name": "Again",
                "credential": credential,
                "password": "correct horse battery"
            }),
            auth,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"detail": "unknown, used, or expired challenge"})
    );

    // --- wrong origin / wrong rp binding → generic verification failure.
    // Each attempt gets a fresh ceremony: challenges are single-use.
    for (kind, cdj_origin, rp_id) in [
        ("origin", "https://evil.example.com", RP_ID),
        ("rp_id", ORIGIN, "other.example.com"),
    ] {
        let (status, options) = send(
            &state,
            request(
                "POST",
                "/api/auth/mfa/webauthn/register/begin",
                json!({}),
                auth,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{options}");
        let challenge = challenge_bytes(&options);
        let aaguid = [0x22u8; 16];
        let auth_data = auth_data_bytes(
            rp_id,
            REG_FLAGS,
            0,
            Some((&aaguid, credential_id, key.cose())),
        );
        let cdj = client_data_json("webauthn.create", &challenge, cdj_origin);
        let att_obj = attestation_object("none", Value::Map(Vec::new()), &auth_data);
        let att = registration_credential(credential_id, &cdj, &att_obj, None);
        let (status, body) = send(
            &state,
            request(
                "POST",
                "/api/auth/mfa/webauthn/register/finish",
                json!({
                    "name": kind,
                    "credential": att,
                    "password": "correct horse battery"
                }),
                auth,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}: {body}");
        assert_eq!(body, json!({"detail": "registration verification failed"}));
    }

    // --- login/begin (public, discoverable) → options without allowCredentials.
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/begin",
            json!({}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    assert_eq!(options["rpId"], json!(RP_ID));
    assert_eq!(options["allowCredentials"], json!([]));

    // --- login/finish: counter 0 → 1 (both-zero start is legitimate).
    let challenge = challenge_bytes(&options);
    let credential = make_assertion(&key, &challenge, credential_id, 1);
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/finish",
            json!({"credential": credential}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["access_token"].is_string());
    assert_eq!(body["token_type"], json!("bearer"));

    // --- replaying the same (now consumed) challenge fails with the generic 401.
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/finish",
            json!({"credential": credential}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({"detail": "passkey authentication failed"}));

    // --- clone detection: a counter that does not advance is rejected.
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/begin",
            json!({}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let challenge = challenge_bytes(&options);
    let stale = make_assertion(&key, &challenge, credential_id, 1); // stored is 1
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/finish",
            json!({"credential": stale}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({"detail": "passkey authentication failed"}));

    // --- an advancing counter logs in again.
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/begin",
            json!({}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let challenge = challenge_bytes(&options);
    let advancing = make_assertion(&key, &challenge, credential_id, 2);
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/finish",
            json!({"credential": advancing}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn webauthn_challenges_are_bound_to_their_user() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let user_a = make_user(&state, "alice").await;
    let user_b = make_user(&state, "bob").await;
    let token_a = state
        .security
        .jwt()
        .create_access_token(&user_a.to_string(), "readonly", 5, 0)
        .unwrap();
    let token_b = state
        .security
        .jwt()
        .create_access_token(&user_b.to_string(), "readonly", 5, 0)
        .unwrap();

    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&token_a),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let challenge = challenge_bytes(&options);
    let key = FabricatedKey::es256();
    let credential = make_attestation(&key, &challenge, b"alice-credential-id-32bytes!!", 0);

    // Bob cannot finish Alice's ceremony.
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({
                "name": "stolen",
                "credential": credential,
                "password": "correct horse battery"
            }),
            Some(&token_b),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"detail": "challenge does not belong to this user"})
    );
}

/// Expired ceremony challenges must not pile up: every (unauthenticated)
/// `login/begin` inserts a row, and without a purge the table grows without
/// bound.
#[tokio::test]
async fn expired_webauthn_challenges_are_purged() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    for (challenge, expires) in [
        ("expired-challenge", "now() - interval '1 hour'"),
        ("expired-challenge-2", "now() - interval '1 minute'"),
    ] {
        sqlx::query(&format!(
            "INSERT INTO webauthn_challenges \
             (id, challenge, user_id, purpose, expires_at, consumed_at, created_at, updated_at) \
             VALUES ($1, $2, NULL, 'login', {expires}, NULL, now(), now())"
        ))
        .bind(Uuid::new_v4())
        .bind(challenge)
        .execute(&state.pool)
        .await
        .expect("insert expired challenge");
    }
    let before: (i64,) = sqlx::query_as("SELECT count(*) FROM webauthn_challenges")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(before.0, 2);

    purge_expired_webauthn_challenges(&state).await;

    let after: (i64,) = sqlx::query_as("SELECT count(*) FROM webauthn_challenges")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(after.0, 0, "expired challenges are purged");
}

#[tokio::test]
async fn webauthn_setup_flow_logs_the_admin_in() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let user_id = make_user(&state, "admin").await;
    let setup_token = state
        .security
        .jwt()
        .create_mfa_challenge_token(
            &user_id.to_string(),
            crate::security::jwt::MFA_SETUP_SCOPE,
            5,
            0,
        )
        .unwrap();

    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&setup_token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let challenge = challenge_bytes(&options);
    let key = FabricatedKey::es256();
    let credential = make_attestation(&key, &challenge, b"setup-credential-id-32bytes!!!", 0);
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({"name": "First passkey", "credential": credential}),
            Some(&setup_token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Setup flow (admin first-time) came in with only a setup token → login.
    assert!(body["access_token"].is_string());
}

#[tokio::test]
async fn webauthn_not_configured_fails_closed() {
    // No rp_id/origin at all.
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let user_id = make_user(&state, "pk-user").await;
    let token = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"detail": "WebAuthn is not configured"}));
}

#[tokio::test]
async fn webauthn_rejects_an_ip_rp_id() {
    let Some((state, _guard)) = fresh_state(Config {
        webauthn_rp_id: "192.0.2.1".into(),
        webauthn_origin: "https://192.0.2.13".into(),
        ..Config::default()
    })
    .await
    else {
        return;
    };
    let user_id = make_user(&state, "pk-user").await;
    let token = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"detail": "webauthn_rp_id must be a registrable domain, not an IP"})
    );
}

async fn make_totp_user(state: &AuthState, username: &str) -> (Uuid, String) {
    let user_id = make_user(state, username).await;
    let secret = crate::security::generate_totp_secret();
    let secret_enc = encrypt_totp_secret(state, &secret).unwrap();
    crate::models::user::set_mfa(&state.pool, user_id, &secret_enc, chrono::Utc::now())
        .await
        .unwrap();
    (user_id, secret)
}

fn totp_tokens(state: &AuthState, user_id: Uuid) -> (String, String) {
    let access = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let challenge = state
        .security
        .jwt()
        .create_mfa_challenge_token(&user_id.to_string(), super::MFA_SCOPE, 5, 0)
        .unwrap();
    (access, challenge)
}

#[tokio::test]
async fn totp_code_used_at_verify_cannot_replay_for_regenerate_or_disable() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let (user_id, secret) = make_totp_user(&state, "totp-replay-verify").await;
    let (access, challenge) = totp_tokens(&state, user_id);
    let code = crate::security::totp_code_at(&secret, now_unix()).unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/verify",
            json!({"code": code}),
            Some(&challenge),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/backup-codes/regenerate",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, json!({"detail": "invalid code"}));

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/disable",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, json!({"detail": "valid second factor required"}));

    let user = crate::models::user::get_by_id(&state.pool, user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.totp_enabled, "TOTP must stay enabled");
}

#[tokio::test]
async fn totp_code_used_for_regenerate_cannot_replay() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let (user_id, secret) = make_totp_user(&state, "totp-replay-regenerate").await;
    let (access, _challenge) = totp_tokens(&state, user_id);
    // Use the next step so the code is fresh for the current test window.
    let code = crate::security::totp_code_at(&secret, now_unix() + 30).unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/backup-codes/regenerate",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["backup_codes"]
        .as_array()
        .is_some_and(|c| !c.is_empty()));

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/backup-codes/regenerate",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, json!({"detail": "invalid code"}));

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/disable",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, json!({"detail": "valid second factor required"}));

    let user = crate::models::user::get_by_id(&state.pool, user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.totp_enabled, "TOTP must stay enabled");
}

#[tokio::test]
async fn next_step_totp_code_and_backup_code_still_work_for_reauth() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let (user_id, secret) = make_totp_user(&state, "totp-replay-next").await;
    let (access, _challenge) = totp_tokens(&state, user_id);
    let next_code = crate::security::totp_code_at(&secret, now_unix() + 30).unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/backup-codes/regenerate",
            json!({"code": next_code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let backup_code = "12345-67890";
    let hash = backup_code_hash(&state, backup_code);
    crate::models::webauthn::replace_backup_codes(&state.pool, user_id, &[hash])
        .await
        .unwrap();
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/disable",
            json!({"backup_code": backup_code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let user = crate::models::user::get_by_id(&state.pool, user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!user.totp_enabled, "backup code must still disable TOTP");
}

#[tokio::test]
async fn enrollment_code_is_consumed_on_activation() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let user_id = make_user(&state, "totp-enroll-replay").await;
    let (access, _challenge) = totp_tokens(&state, user_id);

    let (status, begin) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let secret = begin["secret"].as_str().unwrap();
    let code = crate::security::totp_code_at(secret, now_unix()).unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code, "password": "correct horse battery"}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["backup_codes"]
        .as_array()
        .is_some_and(|c| !c.is_empty()));

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/backup-codes/regenerate",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, json!({"detail": "invalid code"}));
}

#[tokio::test]
async fn webauthn_settings_row_overrides_the_env_config() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    crate::models::setting::upsert(
        &state.pool,
        crate::models::setting::SettingValues {
            webauthn_rp_id: RP_ID.into(),
            webauthn_rp_name: "Fleet".into(),
            webauthn_origin: ORIGIN.into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let user_id = make_user(&state, "pk-user").await;
    let token = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    // DB row wins over env, exactly like `webauthn.rp_config`.
    assert_eq!(options["rp"], json!({"name": "Fleet", "id": RP_ID}));
}

#[tokio::test]
async fn mfa_challenge_token_cannot_be_reused_after_success() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let (user_id, secret) = make_totp_user(&state, "challenge-replay").await;
    let (_access, challenge) = totp_tokens(&state, user_id);
    let code = crate::security::totp_code_at(&secret, now_unix()).unwrap();
    let next_code = crate::security::totp_code_at(&secret, now_unix() + 30).unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/verify",
            json!({"code": code}),
            Some(&challenge),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Even with a fresh, still-valid TOTP code the same challenge is dead.
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/verify",
            json!({"code": next_code}),
            Some(&challenge),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, json!({"detail": "invalid challenge token"}));
}

#[tokio::test]
async fn enabling_totp_requires_recent_identity_proof() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let user_id = make_user(&state, "totp-reauth").await;
    let access = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, begin) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let secret = begin["secret"].as_str().unwrap();
    let code = crate::security::totp_code_at(secret, now_unix()).unwrap();

    for proof in [json!({}), json!({"password": "wrong password"})] {
        let mut body = proof;
        body["code"] = json!(code);
        let (status, resp) = send(
            &state,
            request(
                "POST",
                "/api/auth/mfa/totp/enroll/finish",
                body,
                Some(&access),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{resp}");
    }

    let (status, resp) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code, "password": "correct horse battery"}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
}

#[tokio::test]
async fn adding_a_passkey_accepts_password_totp_or_backup_code_as_proof() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let (user_id, secret) = make_totp_user(&state, "passkey-reauth").await;
    let (access, _challenge) = totp_tokens(&state, user_id);
    let key = FabricatedKey::es256();

    // No proof at all → 401.
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let attestation = make_attestation(
        &key,
        &challenge_bytes(&options),
        b"reauth-totp-credential-32bytes!!",
        0,
    );
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({"name": "second", "credential": attestation}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // TOTP code is accepted (the same credential was not consumed by the 401).
    let code = crate::security::totp_code_at(&secret, now_unix()).unwrap();
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({"name": "second", "credential": attestation, "code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A backup code also proves identity for a new passkey.
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let backup_code = "12345-67890";
    let hash = backup_code_hash(&state, backup_code);
    crate::models::webauthn::replace_backup_codes(&state.pool, user_id, &[hash])
        .await
        .unwrap();
    let attestation = make_attestation(
        &key,
        &challenge_bytes(&options),
        b"reauth-backup-credential-32byte!",
        0,
    );
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({"name": "third", "credential": attestation, "backup_code": backup_code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn adding_a_factor_accepts_an_existing_passkey_as_proof() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let user = crate::models::user::create(
        &state.pool,
        UserNew {
            username: "sso-passkey".into(),
            password_hash: None,
            role: crate::models::enums::UserRole::Readonly,
            is_active: true,
            ..UserNew::default()
        },
    )
    .await
    .unwrap();
    let existing_key = FabricatedKey::es256();
    let existing_id = b"sso-existing-passkey-32bytes!!!!";
    crate::models::webauthn::create_credential(
        &state.pool,
        crate::models::webauthn::CredentialNew {
            user_id: user.id,
            name: "existing".into(),
            credential_id: crate::services::webauthn::b64u_encode(existing_id),
            public_key: existing_key.cose().to_vec(),
            sign_count: 5,
            transports: None,
            aaguid: None,
        },
    )
    .await
    .unwrap();
    let access = state
        .security
        .jwt()
        .create_access_token(&user.id.to_string(), "readonly", 5, 0)
        .unwrap();

    let (status, begin) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let secret = begin["secret"].as_str().unwrap();
    let code = crate::security::totp_code_at(secret, now_unix()).unwrap();
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/login/begin",
            json!({}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let assertion = make_assertion(&existing_key, &challenge_bytes(&options), existing_id, 6);

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code, "assertion": assertion}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn an_sso_only_account_can_enrol_its_first_factor() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let totp_user = crate::models::user::create(
        &state.pool,
        UserNew {
            username: "sso-first-totp".into(),
            password_hash: None,
            role: crate::models::enums::UserRole::Readonly,
            is_active: true,
            ..UserNew::default()
        },
    )
    .await
    .unwrap();
    let access = state
        .security
        .jwt()
        .create_access_token(&totp_user.id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, begin) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let secret = begin["secret"].as_str().unwrap();
    let code = crate::security::totp_code_at(secret, now_unix()).unwrap();
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let passkey_user = crate::models::user::create(
        &state.pool,
        UserNew {
            username: "sso-first-passkey".into(),
            password_hash: None,
            role: crate::models::enums::UserRole::Readonly,
            is_active: true,
            ..UserNew::default()
        },
    )
    .await
    .unwrap();
    let access = state
        .security
        .jwt()
        .create_access_token(&passkey_user.id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let key = FabricatedKey::es256();
    let attestation = make_attestation(
        &key,
        &challenge_bytes(&options),
        b"sso-first-passkey-credential-32!",
        0,
    );
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({"name": "first", "credential": attestation}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn totp_enroll_begin_does_not_consume_a_backup_code_proof() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let user_id = make_user(&state, "totp-backup-proof").await;
    let access = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let backup_code = "12345-67890";
    let hash = backup_code_hash(&state, backup_code);
    crate::models::webauthn::replace_backup_codes(&state.pool, user_id, &[hash])
        .await
        .unwrap();

    // The begin installs only a pending secret: it must not consume the proof
    // the finish will need.
    let (status, begin) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({"backup_code": backup_code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let secret = begin["secret"].as_str().unwrap();
    let code = crate::security::totp_code_at(secret, now_unix()).unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code, "backup_code": backup_code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["backup_codes"]
        .as_array()
        .is_some_and(|c| !c.is_empty()));
}

#[tokio::test]
async fn totp_enroll_begin_requires_no_proof_and_ignores_supplied_proof() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let user_id = make_user(&state, "totp-begin-no-proof").await;
    let access = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Proof is only checked at finish (after the throttle): a begin carrying a
    // wrong password succeeds instead of probing password hashes.
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({"password": "wrong password"}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn webauthn_register_begin_requires_no_proof_and_ignores_supplied_proof() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let user_id = make_user(&state, "passkey-begin-no-proof").await;
    let access = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({"password": "wrong password"}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn passkey_enroll_accepts_a_totp_code_sent_to_begin_and_finish() {
    let Some((state, _guard)) = fresh_state(wa_config()).await else {
        return;
    };
    let (user_id, secret) = make_totp_user(&state, "passkey-totp-proof").await;
    let (access, _challenge) = totp_tokens(&state, user_id);
    let code = crate::security::totp_code_at(&secret, now_unix()).unwrap();
    let key = FabricatedKey::es256();

    let (status, options) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/begin",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let attestation = make_attestation(
        &key,
        &challenge_bytes(&options),
        b"passkey-totp-proof-credential-32!",
        0,
    );

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/webauthn/register/finish",
            json!({"name": "totp proof", "credential": attestation, "code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], json!("totp proof"));
}

#[tokio::test]
async fn totp_enroll_finish_without_proof_is_unauthorized() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let user_id = make_user(&state, "totp-finish-no-proof").await;
    let access = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, begin) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let secret = begin["secret"].as_str().unwrap();
    let code = crate::security::totp_code_at(secret, now_unix()).unwrap();

    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn totp_enroll_finish_bad_password_goes_through_the_throttle() {
    let Some((state, _guard)) = fresh_state(Config::default()).await else {
        return;
    };
    let user_id = make_user(&state, "totp-finish-throttle").await;
    let access = state
        .security
        .jwt()
        .create_access_token(&user_id.to_string(), "readonly", 5, 0)
        .unwrap();
    let (status, begin) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/begin",
            json!({}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let secret = begin["secret"].as_str().unwrap();
    let code = crate::security::totp_code_at(secret, now_unix()).unwrap();

    for attempt in 0..10 {
        let (status, body) = send(
            &state,
            request(
                "POST",
                "/api/auth/mfa/totp/enroll/finish",
                json!({"code": code, "password": "wrong password"}),
                Some(&access),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {body}"
        );
    }
    let (status, body) = send(
        &state,
        request(
            "POST",
            "/api/auth/mfa/totp/enroll/finish",
            json!({"code": code, "password": "wrong password"}),
            Some(&access),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
}
