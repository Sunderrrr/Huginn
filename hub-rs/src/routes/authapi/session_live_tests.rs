//! Session revocation against a live PostgreSQL (audit finding F-08).
//!
//! The hub re-reads the user on every request; the `session_epoch` counter
//! is what turns "the credential was rotated" into "the sessions opened with
//! it are dead". These tests pin the behaviour: a logout, a password change
//! and an MFA reset each invalidate the tokens issued before them.
//!
//! Skipped unless `HUGINN_TEST_DATABASE_URL` is set.
use crate::config::Config;
use crate::models::enums::UserRole;
use crate::models::setting::SettingValues;
use crate::models::user::UserNew;
use crate::routes::authapi::AuthState;
use axum::body::Body;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery";

/// A clean database with the authapi router mounted.
async fn fresh_state() -> Option<(AuthState, tokio::sync::MutexGuard<'static, ()>)> {
    // These tests are about the session epoch, not the second factor:
    // without it the login would answer `mfa_setup_required` instead of
    // an access token.
    fresh_state_with(Config {
        require_admin_mfa: false,
        ..Config::default()
    })
    .await
}

async fn fresh_state_with(
    config: Config,
) -> Option<(AuthState, tokio::sync::MutexGuard<'static, ()>)> {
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

async fn make_admin(state: &AuthState) -> Uuid {
    crate::models::user::create(
        &state.pool,
        UserNew {
            username: "admin".into(),
            password_hash: Some(crate::security::hash_password(PASSWORD).unwrap()),
            role: UserRole::Admin,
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
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

/// Log in and return the access token.
async fn login(state: &AuthState) -> String {
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "POST",
            "/api/auth/login",
            json!({"username": "admin", "password": PASSWORD}),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The status the API answers for `GET /api/auth/me` with this token.
async fn me_status(state: &AuthState, token: &str) -> StatusCode {
    let app = crate::routes::authapi::router(state.clone());
    let response =
        tower::ServiceExt::oneshot(app, request("GET", "/api/auth/me", json!({}), Some(token)))
            .await
            .unwrap();
    response.status()
}

/// Log in and return the challenge token (MFA or forced setup).
async fn login_challenge(state: &AuthState) -> String {
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "POST",
            "/api/auth/login",
            json!({"username": "admin", "password": PASSWORD}),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    body["challenge_token"]
        .as_str()
        .unwrap_or_else(|| panic!("expected a challenge token: {body}"))
        .to_owned()
}

/// `POST` a JSON body and return the status and decoded body.
async fn post_json(
    state: &AuthState,
    uri: &str,
    body: serde_json::Value,
    token: &str,
) -> (StatusCode, serde_json::Value) {
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(app, request("POST", uri, body, Some(token)))
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (status, body)
}

/// `POST` an empty JSON body and return the status and decoded body.
async fn post_empty(state: &AuthState, uri: &str, token: &str) -> (StatusCode, serde_json::Value) {
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(app, request("POST", uri, json!({}), Some(token)))
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (status, body)
}

#[tokio::test]
async fn a_token_works_until_the_session_is_revoked() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    make_admin(&state).await;

    let token = login(&state).await;
    assert_eq!(me_status(&state, &token).await, StatusCode::OK);

    // Logging out ends the session for real: the epoch is bumped, so the
    // token that just authenticated is refused from now on.
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request("POST", "/api/auth/logout", json!({}), Some(&token)),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    assert_eq!(me_status(&state, &token).await, StatusCode::UNAUTHORIZED);

    // A new login works and carries the new epoch.
    let fresh = login(&state).await;
    assert_eq!(me_status(&state, &fresh).await, StatusCode::OK);
}

#[tokio::test]
async fn a_password_change_revokes_the_sessions_opened_with_the_old_one() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user_id = make_admin(&state).await;

    let token = login(&state).await;
    assert_eq!(me_status(&state, &token).await, StatusCode::OK);

    // The user rotates their own password (old password required).
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "PUT",
            &format!("/api/users/{user_id}/password"),
            json!({"old_password": PASSWORD, "new_password": "a brand new passphrase"}),
            Some(&token),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // The token issued with the old password is dead.
    assert_eq!(me_status(&state, &token).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_mfa_reset_revokes_the_sessions_opened_with_the_factor() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user_id = make_admin(&state).await;

    let token = login(&state).await;
    assert_eq!(me_status(&state, &token).await, StatusCode::OK);

    // An admin resets the factors of the account (the compromised-factor
    // case): the sessions opened with it must die too.
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "POST",
            &format!("/api/users/{user_id}/mfa/reset"),
            json!({"include_passkeys": false}),
            Some(&token),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(me_status(&state, &token).await, StatusCode::UNAUTHORIZED);
}

/// A valid hash produced with older Argon2 parameters (triggers rehash).
fn old_params_password_hash() -> String {
    crate::security::hash_password_with(
        PASSWORD,
        crate::security::PasswordParams {
            time_cost: 1,
            memory_cost: 4096,
            parallelism: 1,
            hash_len: 32,
            salt_len: 16,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn a_transparent_rehash_at_login_keeps_sessions_and_mcp_tokens_alive() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let old_hash = old_params_password_hash();
    assert!(crate::security::needs_rehash(&old_hash));
    let user = crate::models::user::create(
        &state.pool,
        UserNew {
            username: "admin".into(),
            password_hash: Some(old_hash.clone()),
            role: UserRole::Admin,
            is_active: true,
            ..UserNew::default()
        },
    )
    .await
    .unwrap();

    let mcp_plaintext = "existing-mcp-token";
    crate::models::mcp_token::create(
        &state.pool,
        crate::models::mcp_token::McpTokenNew {
            user_id: user.id,
            token_hash: state.security.hash_secret(mcp_plaintext),
            name: "cli".into(),
            allowed_ip: None,
            expires_in_days: 90,
        },
    )
    .await
    .unwrap();

    let token = login(&state).await;
    assert_eq!(
        me_status(&state, &token).await,
        StatusCode::OK,
        "the token issued right after the rehash must be accepted"
    );

    let after = crate::models::user::get_by_id(&state.pool, user.id)
        .await
        .unwrap()
        .unwrap();
    let new_hash = after.password_hash.clone().unwrap();
    assert_ne!(new_hash, old_hash, "the stored hash was refreshed");
    assert!(!crate::security::needs_rehash(&new_hash));
    assert!(crate::security::verify_password(PASSWORD, Some(&new_hash)));
    assert_eq!(after.session_epoch, user.session_epoch);
    assert_eq!(after.credential_epoch, user.credential_epoch);

    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder()
            .uri("/api/auth/me")
            .header(
                "x-mcp-service-token",
                state.config.mcp_service_token.clone(),
            )
            .header("x-mcp-on-behalf-of", mcp_plaintext)
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "an existing MCP token must survive a transparent rehash"
    );
}

#[tokio::test]
async fn a_rehash_does_not_overwrite_a_concurrent_password_change() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let old_hash = old_params_password_hash();
    let user = crate::models::user::create(
        &state.pool,
        UserNew {
            username: "admin".into(),
            password_hash: Some(old_hash),
            role: UserRole::Admin,
            is_active: true,
            ..UserNew::default()
        },
    )
    .await
    .unwrap();

    // Simulate a password change racing between the hash check and the
    // rehash write: touch_last_login runs right before the rehash update.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION test_concurrent_password_change() RETURNS trigger AS $$ \
         BEGIN \
             IF NEW.last_login_at IS DISTINCT FROM OLD.last_login_at THEN \
                 NEW.password_hash := 'changed-concurrently'; \
             END IF; \
             RETURN NEW; \
         END; \
         $$ LANGUAGE plpgsql",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER test_concurrent_password_change \
         BEFORE UPDATE OF last_login_at ON users \
         FOR EACH ROW EXECUTE FUNCTION test_concurrent_password_change()",
    )
    .execute(&state.pool)
    .await
    .unwrap();

    let _token = login(&state).await;
    let after = crate::models::user::get_by_id(&state.pool, user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after.password_hash.as_deref(),
        Some("changed-concurrently"),
        "the rehash must not overwrite a hash changed after it was verified"
    );
    assert_eq!(after.session_epoch, user.session_epoch);
    assert_eq!(after.credential_epoch, user.credential_epoch);
}

#[tokio::test]
async fn a_password_alone_does_not_open_an_account_that_has_a_passkey() {
    // Audit C5: with a passkey registered, the password login must not hand
    // out an access token; the passkey ceremony is what issues it.
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user_id = make_admin(&state).await;
    add_passkey(&state, user_id, "dGVzdC1jcmVkZW50aWFs").await;

    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "POST",
            "/api/auth/login",
            json!({"username": "admin", "password": PASSWORD}),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        body.get("access_token").is_none(),
        "password login must not issue a token to a passkey account: {body}"
    );
    assert_eq!(
        body.get("challenge_token"),
        Some(&serde_json::Value::Null),
        "the key stays in the response, as an explicit null"
    );
    assert_eq!(body["mfa_required"], json!(true));
    assert_eq!(body["methods"], json!(["passkey"]));
}

/// Register a dummy passkey for `user_id` (the login only counts them).
async fn add_passkey(state: &AuthState, user_id: Uuid, credential_id: &str) -> Uuid {
    crate::models::webauthn::create_credential(
        &state.pool,
        crate::models::webauthn::CredentialNew {
            user_id,
            name: "test key".into(),
            credential_id: credential_id.into(),
            public_key: vec![1, 2, 3],
            sign_count: 0,
            transports: None,
            aaguid: None,
        },
    )
    .await
    .unwrap()
    .id
}

/// `POST /api/auth/login` and return the status and the raw body.
async fn password_login(
    state: &AuthState,
    username: &str,
    password: &str,
) -> (StatusCode, axum::body::Bytes) {
    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "POST",
            "/api/auth/login",
            json!({"username": username, "password": password}),
            None,
        ),
    )
    .await
    .unwrap();
    let status = response.status();
    (
        status,
        response.into_body().collect().await.unwrap().to_bytes(),
    )
}

#[tokio::test]
async fn a_wrong_password_on_a_passkey_account_looks_like_any_wrong_password() {
    // Audit C5: the "passkey required" answer comes only after a correct
    // password; a wrong one must not reveal that the account has a passkey.
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let with_passkey = make_admin(&state).await;
    add_passkey(&state, with_passkey, "d3JvbmctcGFzc3dvcmQ").await;
    crate::models::user::create(
        &state.pool,
        UserNew {
            username: "plain".into(),
            password_hash: Some(crate::security::hash_password(PASSWORD).unwrap()),
            role: UserRole::Admin,
            is_active: true,
            ..UserNew::default()
        },
    )
    .await
    .unwrap();

    let (status_passkey, body_passkey) = password_login(&state, "admin", "wrong password").await;
    let (status_plain, body_plain) = password_login(&state, "plain", "wrong password").await;
    assert_eq!(status_passkey, StatusCode::UNAUTHORIZED);
    assert_eq!(status_plain, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_passkey, body_plain,
        "same 401 body with or without a passkey"
    );
    assert!(!String::from_utf8_lossy(&body_passkey).contains("passkey"));
}

#[tokio::test]
async fn an_ldap_account_with_a_passkey_gets_no_token_from_the_password() {
    // Audit C5, LDAP path: a directory bind is still only a first factor.
    // No directory runs in the tests, so this drives the second-factor step
    // that the LDAP branch of `login` calls, with a real LDAP-origin account.
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user = crate::services::ldap::upsert_ldap_user(
        &state.pool,
        "uid=alice,ou=users,dc=example,dc=test",
        "alice",
        Some("alice@example.test"),
    )
    .await
    .unwrap();
    add_passkey(&state, user.id, "bGRhcC1wYXNza2V5").await;

    let response = crate::routes::authapi::auth::second_factor_step(
        &state,
        Some("127.0.0.1".into()),
        user,
        state.config.require_admin_mfa,
    )
    .await
    .unwrap();
    let body = serde_json::to_value(&response.0).unwrap();
    assert!(
        body.get("access_token").is_none(),
        "LDAP password login must not issue a token to a passkey account: {body}"
    );
    assert_eq!(body["mfa_required"], json!(true));
    assert_eq!(body["methods"], json!(["passkey"]));
}

#[tokio::test]
async fn an_account_with_totp_and_a_passkey_gets_a_challenge_never_a_token() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user_id = make_admin(&state).await;
    add_passkey(&state, user_id, "dG90cC1hbmQtcGFzc2tleQ").await;
    sqlx::query("UPDATE users SET totp_enabled = true WHERE id = $1")
        .bind(user_id)
        .execute(&state.pool)
        .await
        .unwrap();

    let (status, body) = password_login(&state, "admin", PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        body.get("access_token").is_none(),
        "TOTP + passkey account must get a challenge: {body}"
    );
    assert_eq!(body["mfa_required"], json!(true));
    assert!(!body["challenge_token"].as_str().unwrap().is_empty());
}

/// Audit finding C1 (F-08): logout also revokes the right to start an MFA
/// enrollment (passkey or TOTP), not only the business API.
#[tokio::test]
async fn a_logged_out_token_cannot_begin_mfa_enrollment() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    make_admin(&state).await;
    let token = login(&state).await;

    // Before logout the token is accepted by both enrollment endpoints. The
    // passkey endpoint answers 400 here (WebAuthn is not configured in this
    // state), which is not an authentication refusal.
    let (status, body) = post_empty(&state, "/api/auth/mfa/webauthn/register/begin", &token).await;
    assert_ne!(status, StatusCode::UNAUTHORIZED, "before logout: {body}");
    let (status, body) = post_empty(&state, "/api/auth/mfa/totp/enroll/begin", &token).await;
    assert_eq!(status, StatusCode::OK, "before logout: {body}");

    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request("POST", "/api/auth/logout", json!({}), Some(&token)),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    for uri in [
        "/api/auth/mfa/webauthn/register/begin",
        "/api/auth/mfa/totp/enroll/begin",
    ] {
        let (status, body) = post_empty(&state, uri, &token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}: {body}");
        assert_eq!(body["detail"], json!("session revoked"), "{uri}: {body}");
    }
}

/// Audit C15: an `mfa` challenge token no longer survives an epoch bump.
/// A logout, password change or MFA reset between the password step and the
/// code entry must refuse the token, even with a valid TOTP code.
#[tokio::test]
async fn an_mfa_challenge_token_is_refused_after_an_epoch_bump() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user_id = make_admin(&state).await;
    let secret = crate::security::generate_totp_secret();
    let secret_enc = crate::routes::authapi::encrypt_totp_secret(&state, &secret).unwrap();
    crate::models::user::set_mfa(&state.pool, user_id, &secret_enc, chrono::Utc::now())
        .await
        .unwrap();

    let stale = login_challenge(&state).await;
    crate::models::user::bump_session_epoch(&state.pool, user_id)
        .await
        .unwrap();

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let code = crate::security::totp_code_at(&secret, now).unwrap();

    let (status, body) = post_json(
        &state,
        "/api/auth/mfa/verify",
        json!({"code": code}),
        &stale,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["detail"], json!("invalid challenge token"), "{body}");

    // A challenge issued after the bump carries the new epoch and works.
    let fresh = login_challenge(&state).await;
    let (status, body) = post_json(
        &state,
        "/api/auth/mfa/verify",
        json!({"code": code}),
        &fresh,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["access_token"].is_string(), "{body}");
}

/// Audit C15: an `mfa_setup` token issued before an epoch bump is refused by
/// enrollment (forced first-time setup is not an exemption from revocation).
#[tokio::test]
async fn an_mfa_setup_token_is_refused_after_an_epoch_bump() {
    let Some((state, _guard)) = fresh_state_with(Config {
        require_admin_mfa: true,
        ..Config::default()
    })
    .await
    else {
        return;
    };
    let user_id = make_admin(&state).await;

    let stale = login_challenge(&state).await;
    crate::models::user::bump_session_epoch(&state.pool, user_id)
        .await
        .unwrap();
    let (status, body) = post_empty(&state, "/api/auth/mfa/totp/enroll/begin", &stale).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["detail"], json!("session revoked"), "{body}");

    // A fresh login after the bump issues a setup token for the new epoch.
    let fresh = login_challenge(&state).await;
    let (status, body) = post_empty(&state, "/api/auth/mfa/totp/enroll/begin", &fresh).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Audit C15: the forced first-time enrollment still completes end to end;
/// the same `mfa_setup` token drives both begin and finish.
#[tokio::test]
async fn forced_mfa_setup_completes_with_one_setup_token() {
    let Some((state, _guard)) = fresh_state_with(Config {
        require_admin_mfa: true,
        ..Config::default()
    })
    .await
    else {
        return;
    };
    make_admin(&state).await;

    let setup_token = login_challenge(&state).await;
    let (status, body) = post_empty(&state, "/api/auth/mfa/totp/enroll/begin", &setup_token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let secret = body["secret"].as_str().unwrap();

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let code = crate::security::totp_code_at(secret, now).unwrap();
    let (status, body) = post_json(
        &state,
        "/api/auth/mfa/totp/enroll/finish",
        json!({"code": code}),
        &setup_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["access_token"].is_string(),
        "setup flow logs the admin in: {body}"
    );
}

/// Audit C16: removing a passkey revokes the sessions opened with it, so a
/// stolen token cannot outlive a compromised authenticator.
#[tokio::test]
async fn deleting_a_passkey_revokes_existing_sessions() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user_id = make_admin(&state).await;
    let token = login(&state).await;
    assert_eq!(me_status(&state, &token).await, StatusCode::OK);
    let cred_id = add_passkey(&state, user_id, "ZGVsZXRlLXN1Y2Nlc3M").await;

    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "DELETE",
            &format!("/api/auth/mfa/webauthn/credentials/{cred_id}"),
            json!({}),
            Some(&token),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    assert_eq!(me_status(&state, &token).await, StatusCode::UNAUTHORIZED);
}

/// Audit C16: a delete refused by the lockout guard leaves the session alive.
#[tokio::test]
async fn a_refused_passkey_delete_keeps_the_session() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let user_id = make_admin(&state).await;
    let token = login(&state).await;
    let cred_id = add_passkey(&state, user_id, "ZGVsZXRlLXJlZnVzZWQ").await;
    // Passwordless and TOTP-less with this passkey as the only factor, so the
    // lockout guard refuses the delete.
    sqlx::query("UPDATE users SET password_hash = NULL WHERE id = $1")
        .bind(user_id)
        .execute(&state.pool)
        .await
        .unwrap();

    let app = crate::routes::authapi::router(state.clone());
    let response = tower::ServiceExt::oneshot(
        app,
        request(
            "DELETE",
            &format!("/api/auth/mfa/webauthn/credentials/{cred_id}"),
            json!({}),
            Some(&token),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    assert_eq!(me_status(&state, &token).await, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// OIDC: the admin settings row is the only source of truth
// ---------------------------------------------------------------------------

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = Body::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(json!(null))
}

#[derive(Clone)]
struct MockIdp {
    discovery: serde_json::Value,
    jwks: serde_json::Value,
    token: serde_json::Value,
}

async fn mock_discovery(
    axum::extract::State(idp): axum::extract::State<MockIdp>,
) -> axum::Json<serde_json::Value> {
    axum::Json(idp.discovery)
}

async fn mock_jwks(
    axum::extract::State(idp): axum::extract::State<MockIdp>,
) -> axum::Json<serde_json::Value> {
    axum::Json(idp.jwks)
}

async fn mock_token(
    axum::extract::State(idp): axum::extract::State<MockIdp>,
) -> axum::Json<serde_json::Value> {
    axum::Json(idp.token)
}

fn spawn_mock_idp(listener: tokio::net::TcpListener, idp: MockIdp) {
    use axum::routing::{get, post};

    let app = axum::Router::new()
        .route("/.well-known/openid-configuration", get(mock_discovery))
        .route("/jwks", get(mock_jwks))
        .route("/token", post(mock_token))
        .with_state(idp);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
}

#[tokio::test]
async fn oidc_disabled_in_settings_ignores_env_config_and_blocks_network() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = axum::Router::new().fallback(move || {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            (StatusCode::INTERNAL_SERVER_ERROR, "unexpected IdP request")
        }
    });
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let Some((state, _guard)) = fresh_state_with(Config {
        oidc_enabled: true,
        oidc_issuer: issuer.clone(),
        oidc_client_id: "client-1".into(),
        oidc_client_secret: "secret".into(),
        oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
        oidc_post_login_redirect: "http://localhost:5173/login".into(),
        ..Config::default()
    })
    .await
    else {
        return;
    };
    crate::models::setting::upsert(
        &state.pool,
        SettingValues {
            oidc_enabled: false,
            oidc_issuer: issuer.clone(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: Some("secret".into()),
            oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
            ..SettingValues::default()
        },
    )
    .await
    .unwrap();

    let login = axum::http::Request::builder()
        .uri("/api/auth/oidc/login")
        .body(Body::empty())
        .unwrap();
    let login = tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), login)
        .await
        .unwrap();
    let login_status = login.status();
    let login_body = response_json(login).await;

    let callback = axum::http::Request::builder()
        .uri("/api/auth/oidc/callback?code=abc&state=st-1")
        .header(
            "cookie",
            "huginn_oidc_state=st-1; huginn_oidc_nonce=n-1; huginn_oidc_verifier=verifier-1; huginn_oidc_binding=binding-1",
        )
        .body(Body::empty())
        .unwrap();
    let callback =
        tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), callback)
            .await
            .unwrap();
    let callback_status = callback.status();
    let callback_body = response_json(callback).await;

    assert_eq!(login_status, StatusCode::NOT_FOUND, "{login_body}");
    assert_eq!(
        login_body,
        json!({"detail": "OIDC is not enabled"}),
        "login must report disabled OIDC"
    );
    assert_eq!(callback_status, StatusCode::NOT_FOUND, "{callback_body}");
    assert_eq!(
        callback_body,
        json!({"detail": "OIDC is not enabled"}),
        "callback must report disabled OIDC"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a disabled OIDC setting must never contact the provider"
    );

    // A missing settings row is disabled too, even with env OIDC configured.
    sqlx::query("DELETE FROM settings")
        .execute(&state.pool)
        .await
        .unwrap();
    let login = axum::http::Request::builder()
        .uri("/api/auth/oidc/login")
        .body(Body::empty())
        .unwrap();
    let login = tower::ServiceExt::oneshot(crate::routes::authapi::router(state), login)
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(login).await,
        json!({"detail": "OIDC is not enabled"})
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn oidc_enabled_in_settings_starts_login() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    spawn_mock_idp(
        listener,
        MockIdp {
            discovery: json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/auth"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
            }),
            jwks: json!({"keys": []}),
            token: json!({}),
        },
    );

    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    crate::models::setting::upsert(
        &state.pool,
        SettingValues {
            oidc_enabled: true,
            oidc_issuer: issuer.clone(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: Some("secret".into()),
            oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
            ..SettingValues::default()
        },
    )
    .await
    .unwrap();

    let request = axum::http::Request::builder()
        .uri("/api/auth/oidc/login")
        .body(Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(crate::routes::authapi::router(state), request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    let url = body["authorization_url"].as_str().unwrap_or_default();
    assert!(
        url.starts_with(&format!("{issuer}/auth?")),
        "login starts at the configured provider: {body}"
    );
    assert!(url.contains("client_id=client-1"), "{body}");
    assert!(body["state"].as_str().is_some_and(|s| !s.is_empty()));
}

#[tokio::test]
async fn oidc_callback_ignores_env_post_login_redirect_when_settings_empty() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let (id_token, jwk) =
        crate::services::oidc::test_signed_id_token(&issuer, "client-1", "nonce-1");
    spawn_mock_idp(
        listener,
        MockIdp {
            discovery: json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/auth"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
            }),
            jwks: json!({"keys": [jwk]}),
            token: json!({
                "id_token": id_token,
                "access_token": "at",
                "token_type": "Bearer",
            }),
        },
    );

    let Some((state, _guard)) = fresh_state_with(Config {
        oidc_post_login_redirect: "http://localhost:5173/login".into(),
        ..Config::default()
    })
    .await
    else {
        return;
    };
    crate::models::setting::upsert(
        &state.pool,
        SettingValues {
            oidc_enabled: true,
            oidc_issuer: issuer,
            oidc_client_id: "client-1".into(),
            oidc_client_secret: Some("secret".into()),
            oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
            oidc_post_login_redirect: String::new(),
            ..SettingValues::default()
        },
    )
    .await
    .unwrap();

    let request = axum::http::Request::builder()
        .uri("/api/auth/oidc/callback?code=the-code&state=st-1")
        .header(
            "cookie",
            "huginn_oidc_state=st-1; huginn_oidc_nonce=nonce-1; huginn_oidc_verifier=verifier-1; huginn_oidc_binding=binding-1",
        )
        .body(Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(crate::routes::authapi::router(state), request)
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "empty settings redirect must return the token, not a redirect"
    );
    assert!(
        response
            .headers()
            .get(axum::http::header::LOCATION)
            .is_none(),
        "no redirect may come from the environment fallback"
    );
    let body = response_json(response).await;
    assert!(
        body["access_token"].is_string(),
        "callback returns the access token: {body}"
    );
}

#[tokio::test]
async fn oidc_callback_refuses_a_deactivated_account_and_audits_the_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let (id_token, jwk) =
        crate::services::oidc::test_signed_id_token(&issuer, "client-1", "nonce-1");
    spawn_mock_idp(
        listener,
        MockIdp {
            discovery: json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/auth"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
            }),
            jwks: json!({"keys": [jwk]}),
            token: json!({
                "id_token": id_token,
                "access_token": "at",
                "token_type": "Bearer",
            }),
        },
    );

    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    crate::models::setting::upsert(
        &state.pool,
        SettingValues {
            oidc_enabled: true,
            oidc_issuer: issuer,
            oidc_client_id: "client-1".into(),
            oidc_client_secret: Some("secret".into()),
            oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
            ..SettingValues::default()
        },
    )
    .await
    .unwrap();
    let user = crate::models::user::create(
        &state.pool,
        UserNew {
            username: "alice".into(),
            oidc_subject: Some("subject-1".into()),
            role: UserRole::Readonly,
            is_active: false,
            ..UserNew::default()
        },
    )
    .await
    .unwrap();

    let request = axum::http::Request::builder()
        .uri("/api/auth/oidc/callback?code=the-code&state=st-1")
        .header(
            "cookie",
            "huginn_oidc_state=st-1; huginn_oidc_nonce=nonce-1; huginn_oidc_verifier=verifier-1; huginn_oidc_binding=binding-1",
        )
        .body(Body::empty())
        .unwrap();
    let response =
        tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), request)
            .await
            .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let after = crate::models::user::get_by_id(&state.pool, user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.last_login_at.is_none());
    let failed: (i64,) =
        sqlx::query_as("SELECT count(*) FROM audit_log WHERE event_type = 'login_failed'")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(failed.0, 1);
    let login: (i64,) = sqlx::query_as("SELECT count(*) FROM audit_log WHERE event_type = 'login'")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(login.0, 0);
}

#[derive(Clone)]
struct DynamicIdp {
    discovery: serde_json::Value,
    jwks: Arc<tokio::sync::Mutex<serde_json::Value>>,
    token: Arc<tokio::sync::Mutex<serde_json::Value>>,
    captured_form: Arc<tokio::sync::Mutex<String>>,
}

async fn dynamic_discovery(
    axum::extract::State(idp): axum::extract::State<DynamicIdp>,
) -> axum::Json<serde_json::Value> {
    axum::Json(idp.discovery)
}

async fn dynamic_jwks(
    axum::extract::State(idp): axum::extract::State<DynamicIdp>,
) -> axum::Json<serde_json::Value> {
    axum::Json(idp.jwks.lock().await.clone())
}

async fn dynamic_token(
    axum::extract::State(idp): axum::extract::State<DynamicIdp>,
    body: String,
) -> axum::Json<serde_json::Value> {
    *idp.captured_form.lock().await = body;
    axum::Json(idp.token.lock().await.clone())
}

fn set_cookie_header(response: &axum::response::Response, name: &str) -> Option<String> {
    response
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| {
            let first = v.split(';').next()?;
            let (k, value) = first.split_once('=')?;
            (k == name).then(|| value.to_owned())
        })
}

fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1.split('#').next()?;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.to_owned())
    })
}

#[tokio::test]
async fn oidc_pkce_exchange_code_is_single_use_and_bound_to_cookie() {
    use axum::routing::{get, post};
    use base64::Engine;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let idp = DynamicIdp {
        discovery: json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/auth"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
        }),
        jwks: Arc::new(tokio::sync::Mutex::new(json!({"keys": []}))),
        token: Arc::new(tokio::sync::Mutex::new(json!({}))),
        captured_form: Arc::new(tokio::sync::Mutex::new(String::new())),
    };
    let app = axum::Router::new()
        .route("/.well-known/openid-configuration", get(dynamic_discovery))
        .route("/jwks", get(dynamic_jwks))
        .route("/token", post(dynamic_token))
        .with_state(idp.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    crate::models::setting::upsert(
        &state.pool,
        SettingValues {
            oidc_enabled: true,
            oidc_issuer: issuer.clone(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: Some("secret".into()),
            oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
            oidc_post_login_redirect: "http://localhost:5173/login".into(),
            ..SettingValues::default()
        },
    )
    .await
    .unwrap();

    let login = axum::http::Request::builder()
        .uri("/api/auth/oidc/login")
        .body(Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), login)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let set_state = set_cookie_header(&response, "huginn_oidc_state").unwrap();
    let nonce = set_cookie_header(&response, "huginn_oidc_nonce").unwrap();
    let verifier = set_cookie_header(&response, "huginn_oidc_verifier").unwrap();
    let binding = set_cookie_header(&response, "huginn_oidc_binding").unwrap();
    let verifier_cookie = response
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("huginn_oidc_verifier="))
        .unwrap()
        .to_owned();
    assert!(verifier_cookie.contains("HttpOnly"), "{verifier_cookie}");
    assert!(
        verifier_cookie.contains("SameSite=Lax"),
        "{verifier_cookie}"
    );
    let body = response_json(response).await;
    let url = body["authorization_url"].as_str().unwrap();
    assert_eq!(
        query_param(url, "code_challenge_method").as_deref(),
        Some("S256"),
        "{url}"
    );
    let expected_challenge = {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
    };
    assert_eq!(
        query_param(url, "code_challenge").as_deref(),
        Some(expected_challenge.as_str()),
        "{url}"
    );

    let (id_token, jwk) = crate::services::oidc::test_signed_id_token(&issuer, "client-1", &nonce);
    *idp.jwks.lock().await = json!({"keys": [jwk]});
    *idp.token.lock().await = json!({
        "id_token": id_token,
        "access_token": "at",
        "token_type": "Bearer",
    });

    let callback = axum::http::Request::builder()
        .uri(format!(
            "/api/auth/oidc/callback?code=the-code&state={set_state}"
        ))
        .header(
            "cookie",
            format!(
                "huginn_oidc_state={set_state}; huginn_oidc_nonce={nonce}; huginn_oidc_verifier={verifier}; huginn_oidc_binding={binding}"
            ),
        )
        .body(Body::empty())
        .unwrap();
    let response =
        tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), callback)
            .await
            .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let location = response
        .headers()
        .get(axum::http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        !location.contains("access_token"),
        "the token must never travel in the URL: {location}"
    );
    assert!(location.starts_with("http://localhost:5173/login?code="));
    let exchange_code = query_param(&location, "code").expect("one-time code in redirect");
    assert!(
        exchange_code.len() >= 43,
        "32 random bytes encode to at least 43 chars: {exchange_code}"
    );
    let form = idp.captured_form.lock().await.clone();
    assert!(
        form.contains(&format!("code_verifier={verifier}")),
        "PKCE verifier must be sent to the token endpoint: {form}"
    );

    // Wrong binding cookie → 401 and the code is not consumed for the browser.
    let wrong = axum::http::Request::builder()
        .method("POST")
        .uri("/api/auth/oidc/exchange")
        .header("content-type", "application/json")
        .header("cookie", "huginn_oidc_binding=wrong-browser")
        .body(Body::from(json!({"code": exchange_code}).to_string()))
        .unwrap();
    let response = tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), wrong)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Correct browser exchanges the code once for the access token.
    let exchange = axum::http::Request::builder()
        .method("POST")
        .uri("/api/auth/oidc/exchange")
        .header("content-type", "application/json")
        .header("cookie", format!("huginn_oidc_binding={binding}"))
        .body(Body::from(json!({"code": exchange_code}).to_string()))
        .unwrap();
    let response =
        tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), exchange)
            .await
            .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body = response_json(response).await;
    assert!(body["access_token"].is_string(), "{body}");

    // The same code can never be used a second time.
    let replay = axum::http::Request::builder()
        .method("POST")
        .uri("/api/auth/oidc/exchange")
        .header("content-type", "application/json")
        .header("cookie", format!("huginn_oidc_binding={binding}"))
        .body(Body::from(json!({"code": exchange_code}).to_string()))
        .unwrap();
    let response =
        tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), replay)
            .await
            .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oidc_production_refuses_plain_http_issuer() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    spawn_mock_idp(
        listener,
        MockIdp {
            discovery: json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/auth"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
            }),
            jwks: json!({"keys": []}),
            token: json!({}),
        },
    );

    let Some((state, _guard)) = fresh_state_with(Config {
        env: "prod".into(),
        ..Config::default()
    })
    .await
    else {
        return;
    };
    crate::models::setting::upsert(
        &state.pool,
        SettingValues {
            oidc_enabled: true,
            oidc_issuer: issuer,
            oidc_client_id: "client-1".into(),
            oidc_client_secret: Some("secret".into()),
            oidc_redirect_url: "http://localhost:8000/api/auth/oidc/callback".into(),
            ..SettingValues::default()
        },
    )
    .await
    .unwrap();

    let login = axum::http::Request::builder()
        .uri("/api/auth/oidc/login")
        .body(Body::empty())
        .unwrap();
    let response = tower::ServiceExt::oneshot(crate::routes::authapi::router(state), login)
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "production must refuse a plain http issuer"
    );
}

#[tokio::test]
async fn non_admins_get_the_same_403_for_known_and_unknown_password_targets() {
    let Some((state, _guard)) = fresh_state().await else {
        return;
    };
    let make_user = |username: &str, role: UserRole| {
        let state = state.clone();
        let username = username.to_owned();
        async move {
            let password_hash = crate::security::hash_password_with(
                PASSWORD,
                crate::security::PasswordParams {
                    time_cost: 1,
                    memory_cost: 4096,
                    parallelism: 1,
                    hash_len: 32,
                    salt_len: 16,
                },
            )
            .unwrap();
            crate::models::user::create(
                &state.pool,
                UserNew {
                    username,
                    password_hash: Some(password_hash),
                    role,
                    is_active: true,
                    ..UserNew::default()
                },
            )
            .await
            .unwrap()
            .id
        }
    };
    async fn send_json(
        state: &AuthState,
        req: axum::http::Request<Body>,
    ) -> (StatusCode, serde_json::Value) {
        let response =
            tower::ServiceExt::oneshot(crate::routes::authapi::router(state.clone()), req)
                .await
                .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or(json!(null)),
        )
    }

    let _operator_id = make_user("operator", UserRole::Operator).await;
    let target_id = make_user("target", UserRole::Readonly).await;
    let (status, body) = password_login(&state, "operator", PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    let token = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let attempt = |id: Uuid| {
        request(
            "PUT",
            &format!("/api/users/{id}/password"),
            json!({"new_password": "new-new-new-new"}),
            Some(&token),
        )
    };
    let (known_status, known_body) = send_json(&state, attempt(target_id)).await;
    let (unknown_status, unknown_body) = send_json(&state, attempt(Uuid::new_v4())).await;
    assert_eq!(known_status, StatusCode::FORBIDDEN);
    assert_eq!(unknown_status, StatusCode::FORBIDDEN);
    assert_eq!(
        known_body,
        json!({"detail": "admin role required to reset other passwords"})
    );
    assert_eq!(
        known_body, unknown_body,
        "the response must not reveal whether the target account exists"
    );
}
