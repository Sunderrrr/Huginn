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
use crate::models::user::UserNew;
use crate::routes::authapi::AuthState;
use axum::body::Body;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::json;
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
