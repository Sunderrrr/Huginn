//! OIDC / SSO login (`app/api/routes/auth.py` oidc handlers): the state/nonce
//! cookie dance, PKCE, the authorization redirect and the callback exchange.

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::error::ApiError;
use crate::models::audit::AuditNew;
use crate::models::enums::ActorType;
use crate::routes::authapi::TokenResponse;
use crate::services::oidc::{self, OidcClient, OidcConfig};

use std::net::SocketAddr;

use super::{
    client_ip, db_err, map_json_rejection, peer_addr, record_audit, token_response, AuthState,
};

// ---------------------------------------------------------------------------
// GET /api/auth/oidc/login + GET /api/auth/oidc/callback (OIDC / SSO)
// ---------------------------------------------------------------------------

/// `OIDCStartResponse` (`app/schemas/auth.py`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OIDCStartResponse {
    pub authorization_url: String,
    pub state: String,
}

/// Query for the OIDC callback (`?code=...&state=...`).
#[derive(Debug, Deserialize)]
pub(super) struct OidcCallbackQuery {
    code: String,
    state: String,
}

/// Body of `POST /api/auth/oidc/exchange`.
#[derive(Debug, Deserialize)]
pub(super) struct OidcExchangeRequest {
    code: String,
}

const OIDC_STATE_COOKIE: &str = "huginn_oidc_state";
const OIDC_NONCE_COOKIE: &str = "huginn_oidc_nonce";
const OIDC_VERIFIER_COOKIE: &str = "huginn_oidc_verifier";
const OIDC_BINDING_COOKIE: &str = "huginn_oidc_binding";
const EXCHANGE_CODE_TTL: Duration = Duration::from_secs(60);

struct PendingExchange {
    binding_hash: String,
    token: TokenResponse,
    expires_at: Instant,
}

/// Single-use one-time codes handed to the SPA after the OIDC callback. Only a
/// SHA-256 hash of the code and of the browser binding cookie are kept.
#[derive(Clone, Default)]
pub(crate) struct OidcExchangeStore {
    inner: Arc<Mutex<HashMap<String, PendingExchange>>>,
}

impl std::fmt::Debug for OidcExchangeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcExchangeStore").finish_non_exhaustive()
    }
}

impl OidcExchangeStore {
    fn store_with_ttl(&self, code: &str, binding: &str, token: TokenResponse, ttl: Duration) {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.expires_at > now);
        map.insert(
            hash_secret(code),
            PendingExchange {
                binding_hash: hash_secret(binding),
                token,
                expires_at: now + ttl,
            },
        );
    }

    pub(crate) fn store(&self, code: &str, binding: &str, token: TokenResponse) {
        self.store_with_ttl(code, binding, token, EXCHANGE_CODE_TTL);
    }

    pub(crate) fn consume(&self, code: &str, binding: &str) -> Option<TokenResponse> {
        let now = Instant::now();
        let key = hash_secret(code);
        let binding_hash = hash_secret(binding);
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.expires_at > now);
        let entry = map.get(&key)?;
        if !crate::security::constant_time_equals(&entry.binding_hash, &binding_hash) {
            return None;
        }
        map.remove(&key).map(|entry| entry.token)
    }

    #[cfg(test)]
    pub(crate) fn store_expired(&self, code: &str, binding: &str, token: TokenResponse) {
        self.store_with_ttl(code, binding, token, Duration::ZERO);
    }
}

fn hash_secret(value: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use sha2::Digest;
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(value.as_bytes()))
}

/// OIDC is configured exclusively from the admin-managed settings row; the
/// environment only seeds that row on first boot.
async fn oidc_source(state: &AuthState) -> Result<OidcConfig, ApiError> {
    let row = crate::models::setting::get_settings_row(&state.pool)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return Err(ApiError::not_found("OIDC is not enabled"));
    };
    let mut config = OidcConfig::from_setting(&row);
    config.is_prod = state.config.is_prod();
    if !config.is_enabled() {
        return Err(ApiError::not_found("OIDC is not enabled"));
    }
    Ok(config)
}

/// Read a named cookie from the `Cookie` request header.
fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    cookie.split(';').find_map(|pair| {
        let (k, v) = pair.trim().split_once('=')?;
        (k == name).then(|| v.to_owned())
    })
}

/// `_oidc_cookie_kwargs`: HttpOnly, Secure (prod), SameSite=Lax, Max-Age, Path=/.
fn set_cookie(name: &str, value: &str, is_prod: bool, max_age: i64) -> String {
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}",
        secure = if is_prod { "; Secure" } else { "" }
    )
}

fn delete_cookie(name: &str, is_prod: bool) -> String {
    format!(
        "{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}",
        secure = if is_prod { "; Secure" } else { "" }
    )
}

fn append_set_cookie(map: &mut HeaderMap, value: String) -> Result<(), ApiError> {
    let hv =
        header::HeaderValue::from_str(&value).map_err(|_| ApiError::internal("invalid cookie"))?;
    map.append(header::SET_COOKIE, hv);
    Ok(())
}

pub(super) async fn oidc_login(
    State(state): State<AuthState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Response, ApiError> {
    let ip =
        client_ip(&headers, &state.config, peer_addr(peer)).unwrap_or_else(|| "unknown".into());
    if !state.oidc_limiter.allow(&format!("oidc:{ip}")) {
        return Err(ApiError::too_many_requests(
            "too many OIDC attempts; slow down",
        ));
    }
    let config = oidc_source(&state).await?;
    let client = OidcClient::new(config);
    if !client.is_enabled() {
        return Err(ApiError::not_found("OIDC is not enabled"));
    }
    let state_param = OidcClient::new_state();
    let nonce = OidcClient::new_nonce();
    let verifier = OidcClient::new_pkce_verifier();
    let challenge = OidcClient::pkce_challenge(&verifier);
    let binding = OidcClient::new_pkce_verifier();
    let url = client
        .authorization_url(&state_param, &nonce, &challenge)
        .await
        .map_err(|e| {
            tracing::warn!("OIDC authorization URL failed: {e}");
            ApiError::internal("OIDC configuration or discovery failed")
        })?;
    // Bind state (CSRF), nonce (id_token replay), PKCE verifier and the browser
    // binding cookie to this attempt via HttpOnly cookies.
    let is_prod = state.config.is_prod();
    let mut resp_headers = HeaderMap::new();
    append_set_cookie(
        &mut resp_headers,
        set_cookie(OIDC_STATE_COOKIE, &state_param, is_prod, 600),
    )?;
    append_set_cookie(
        &mut resp_headers,
        set_cookie(OIDC_NONCE_COOKIE, &nonce, is_prod, 600),
    )?;
    append_set_cookie(
        &mut resp_headers,
        set_cookie(OIDC_VERIFIER_COOKIE, &verifier, is_prod, 600),
    )?;
    append_set_cookie(
        &mut resp_headers,
        set_cookie(OIDC_BINDING_COOKIE, &binding, is_prod, 600),
    )?;
    let body = OIDCStartResponse {
        authorization_url: url,
        state: state_param,
    };
    Ok((StatusCode::OK, resp_headers, Json(body)).into_response())
}

fn delete_oidc_cookie(response: &mut Response, name: &str, is_prod: bool) -> Result<(), ApiError> {
    append_set_cookie(response.headers_mut(), delete_cookie(name, is_prod))
}

pub(super) async fn oidc_callback(
    State(state): State<AuthState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, ApiError> {
    let is_prod = state.config.is_prod();
    let result = oidc_callback_inner(&state, &headers, peer, query).await;
    let mut response = match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    };
    // The login-attempt cookies never outlive the callback, even on failure.
    // The binding cookie is kept only when a one-time code is still waiting to
    // be exchanged by this browser.
    for name in [OIDC_STATE_COOKIE, OIDC_NONCE_COOKIE, OIDC_VERIFIER_COOKIE] {
        delete_oidc_cookie(&mut response, name, is_prod)?;
    }
    if response.status() != StatusCode::SEE_OTHER {
        delete_oidc_cookie(&mut response, OIDC_BINDING_COOKIE, is_prod)?;
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

async fn oidc_callback_inner(
    state: &AuthState,
    headers: &HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    query: OidcCallbackQuery,
) -> Result<Response, ApiError> {
    let ip = client_ip(headers, &state.config, peer_addr(peer)).unwrap_or_else(|| "unknown".into());
    if !state.oidc_limiter.allow(&format!("oidc:{ip}")) {
        return Err(ApiError::too_many_requests(
            "too many OIDC attempts; slow down",
        ));
    }
    // State (CSRF): the cookie we set at /oidc/login must match the query param.
    let state_ok = cookie_value(headers, OIDC_STATE_COOKIE)
        .map(|cs| crate::security::constant_time_equals(&cs, &query.state))
        .unwrap_or(false);
    if !state_ok {
        return Err(ApiError::bad_request("invalid OIDC state"));
    }
    // Nonce (ID-token replay protection): the cookie we set at /oidc/login must
    // be present. It is *not* optional — the server always hands one out, so a
    // missing cookie means the attempt was tampered with. Accepting the
    // callback without it would silently drop the ID-token replay check.
    let Some(nonce) = cookie_value(headers, OIDC_NONCE_COOKIE) else {
        return Err(ApiError::bad_request("invalid OIDC nonce"));
    };
    let Some(verifier) = cookie_value(headers, OIDC_VERIFIER_COOKIE) else {
        return Err(ApiError::bad_request("invalid OIDC verifier"));
    };
    let Some(binding) = cookie_value(headers, OIDC_BINDING_COOKIE) else {
        return Err(ApiError::bad_request("invalid OIDC binding"));
    };

    let config = oidc_source(state).await?;
    let client = OidcClient::new(config);
    let claims = client
        .exchange_code(&query.code, Some(&nonce), &verifier)
        .await
        .map_err(|e| {
            tracing::warn!("OIDC callback failed: {e}");
            ApiError::unauthorized("OIDC authentication failed")
        })?;

    let user = match oidc::upsert_oidc_user(
        &state.pool,
        &claims.subject,
        &claims.username,
        claims.email.as_deref(),
    )
    .await
    {
        Ok(user) => user,
        Err(oidc::ReconcileError::AccountDisabled) => {
            record_audit(
                state,
                AuditNew::new(ActorType::System, claims.username.clone(), "login_failed"),
                client_ip(headers, &state.config, peer_addr(peer)),
            )
            .await?;
            return Err(ApiError::unauthorized("OIDC authentication failed"));
        }
        // H-2: the SSO username matches a local account that must not be
        // auto-adopted → explicit 403, not a 500.
        Err(e @ oidc::ReconcileError::UsernameTaken) => {
            return Err(ApiError::forbidden(e.to_string()))
        }
        Err(oidc::ReconcileError::Db(err)) => return Err(db_err(err)),
    };
    record_audit(
        state,
        {
            let mut new = AuditNew::new(ActorType::User, user.id.to_string(), "login");
            new.detail = serde_json::json!({"method": "oidc"});
            new
        },
        client_ip(headers, &state.config, peer_addr(peer)),
    )
    .await?;

    let token = token_response(state, &user)?;
    // If a SPA dashboard URL is configured, redirect there with a single-use
    // one-time code bound to this browser's binding cookie.
    let post_login_redirect = client.config().post_login_redirect.clone();
    if !post_login_redirect.is_empty() {
        let code = OidcClient::new_pkce_verifier();
        state.oidc_exchange.store(&code, &binding, token);
        let separator = if post_login_redirect.contains('?') {
            '&'
        } else {
            '?'
        };
        let location = format!("{post_login_redirect}{separator}code={code}");
        let hv = header::HeaderValue::from_str(&location)
            .map_err(|_| ApiError::internal("invalid redirect"))?;
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(header::LOCATION, hv);
        return Ok((StatusCode::SEE_OTHER, resp_headers).into_response());
    }
    Ok((StatusCode::OK, Json(token)).into_response())
}

pub(super) async fn oidc_exchange(
    State(state): State<AuthState>,
    headers: HeaderMap,
    body: Result<Json<OidcExchangeRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let result = oidc_exchange_inner(&state, &headers, body).await;
    let mut response = match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    };
    append_set_cookie(
        response.headers_mut(),
        delete_cookie(OIDC_BINDING_COOKIE, state.config.is_prod()),
    )?;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

async fn oidc_exchange_inner(
    state: &AuthState,
    headers: &HeaderMap,
    body: Result<Json<OidcExchangeRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let body = body.map_err(map_json_rejection)?.0;
    let Some(binding) = cookie_value(headers, OIDC_BINDING_COOKIE) else {
        return Err(ApiError::unauthorized("invalid or expired OIDC code"));
    };
    let Some(token) = state.oidc_exchange.consume(&body.code, &binding) else {
        return Err(ApiError::unauthorized("invalid or expired OIDC code"));
    };
    Ok((StatusCode::OK, Json(token)).into_response())
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::*;
    use axum::body::Body;
    use serde_json::json;
    use tower::ServiceExt;

    // ---- OIDC callback state (CSRF) -------------------------------------

    #[tokio::test]
    async fn oidc_callback_rejects_a_missing_or_mismatched_state() {
        // The state check runs before any database or network work, so this
        // exercises the CSRF guard on the lazy pool. A cookie that does not
        // match the query param (or no cookie at all) must be rejected.
        for cookie in [None, Some("huginn_oidc_state=not-the-same")] {
            let mut builder = axum::http::Request::builder()
                .method("GET")
                .uri("/api/auth/oidc/callback?code=abc&state=expected");
            if let Some(cookie) = cookie {
                builder = builder.header("cookie", cookie);
            }
            let response = router_with_state()
                .oneshot(builder.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                body_json(response).await,
                json!({"detail": "invalid OIDC state"})
            );
        }
    }

    /// The nonce (ID-token replay protection) is NOT optional: the server
    /// always hands one out at `/oidc/login`, so a callback without the
    /// nonce cookie must be refused instead of silently skipping the check.
    #[tokio::test]
    async fn oidc_callback_rejects_a_missing_nonce_cookie() {
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/auth/oidc/callback?code=abc&state=expected")
            .header("cookie", "huginn_oidc_state=expected")
            .body(Body::empty())
            .unwrap();
        let response = router_with_state().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "invalid OIDC nonce"})
        );
    }

    #[tokio::test]
    async fn oidc_exchange_rejects_expired_codes() {
        let state = crate::routes::authapi::support::test_state();
        state.oidc_exchange.store_expired(
            "expired-code",
            "browser-binding",
            crate::routes::authapi::TokenResponse::new("tok".into(), 3600),
        );
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/auth/oidc/exchange")
            .header("content-type", "application/json")
            .header("cookie", "huginn_oidc_binding=browser-binding")
            .body(Body::from(json!({"code": "expired-code"}).to_string()))
            .unwrap();
        let response = crate::routes::authapi::router(state)
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    fn clears_cookie(response: &axum::response::Response, name: &str) -> bool {
        response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.starts_with(&format!("{name}=;")) && v.contains("Max-Age=0"))
    }

    #[tokio::test]
    async fn oidc_exchange_requires_the_binding_cookie_and_is_single_use() {
        let state = crate::routes::authapi::support::test_state();
        state.oidc_exchange.store(
            "one-time-code",
            "browser-binding",
            crate::routes::authapi::TokenResponse::new("tok".into(), 3600),
        );
        let make = |cookie: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/auth/oidc/exchange")
                .header("content-type", "application/json")
                .header("cookie", format!("huginn_oidc_binding={cookie}"))
                .body(Body::from(json!({"code": "one-time-code"}).to_string()))
                .unwrap()
        };
        let wrong = crate::routes::authapi::router(state.clone())
            .oneshot(make("other-browser"))
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(
            clears_cookie(&wrong, "huginn_oidc_binding"),
            "the binding cookie must be cleared on a failed exchange"
        );

        let ok = crate::routes::authapi::router(state.clone())
            .oneshot(make("browser-binding"))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            ok.headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(clears_cookie(&ok, "huginn_oidc_binding"));

        let replay = crate::routes::authapi::router(state)
            .oneshot(make("browser-binding"))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        assert!(clears_cookie(&replay, "huginn_oidc_binding"));
    }
}
