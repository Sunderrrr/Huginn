//! huginn-mcp — the Huginn MCP server. Rust port of mcp/app/server.py.
//!
//! Exposes the hub's fleet-management capabilities as MCP tools so an external
//! agent can drive the fleet. Every tool is a thin delegation to the hub's
//! REST API — no business logic is duplicated, and the server never talks to
//! workers directly.
//!
//!     huginn-mcp                          # stdio
//!     HUGINN_MCP_TRANSPORT=streamable-http huginn-mcp   # remote, per-user Bearer tokens

mod auth;
mod config;
mod hub_client;
mod protocol;
mod tools;

use auth::{AuthLimiter, TokenValidator};
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use hub_client::{CallCtx, HubClient};
use protocol::AppState;
use std::net::SocketAddr;
use std::sync::Arc;

/// Failed authentication attempts allowed per minute and per client before
/// the server starts refusing to even talk to the hub (429). Bounds the
/// amplification an unauthenticated caller can drive through the MCP.
const AUTH_FAILURES_PER_MINUTE: u32 = 30;

#[tokio::main]
async fn main() {
    let settings = Arc::new(config::Settings::from_env());
    // The service token is the MCP's only credential towards the hub: refuse
    // to start without a strong one instead of silently sending an empty
    // header (which a misconfigured hub would accept).
    if let Err(e) = settings.validate() {
        eprintln!("huginn-mcp: {e}");
        std::process::exit(1);
    }
    for w in settings.warnings() {
        eprintln!("huginn-mcp: warning: {w}");
    }
    if settings.trust_proxy && settings.trusted_proxy_cidrs.is_empty() {
        eprintln!(
            "huginn-mcp: warning: HUGINN_MCP_TRUST_PROXY is on but \
             HUGINN_MCP_TRUSTED_PROXY_CIDRS is empty — the client-IP headers are trusted from \
             ANY peer, so a directly reachable MCP port lets a client spoof its IP and bypass \
             the MCP tokens' IP allow-lists. Set HUGINN_MCP_TRUSTED_PROXY_CIDRS to the proxy \
             network."
        );
    }
    let hub = Arc::new(HubClient::new(&settings));
    let state = Arc::new(AppState {
        hub: hub.clone(),
        validator: Arc::new(TokenValidator::new(hub)),
        trust_proxy: settings.trust_proxy,
        trusted_proxies: settings.trusted_proxy_networks(),
        auth_limiter: Arc::new(AuthLimiter::new(AUTH_FAILURES_PER_MINUTE)),
    });

    if settings.transport == "streamable-http" {
        run_http(state, &settings).await;
    } else {
        // In stdio mode the configured per-user token identifies the caller on
        // every hub call; it is sent as X-MCP-On-Behalf-Of and never logged.
        eprintln!(
            "huginn-mcp: stdio transport — acting on behalf of the user from HUGINN_MCP_USER_TOKEN"
        );
        let ctx = CallCtx {
            obo_token: Some(settings.user_token.clone()),
            client_ip: None,
        };
        run_stdio(state, ctx).await;
    }
}

/// MCP over stdio: one JSON-RPC message per line, response per line.
async fn run_stdio(state: Arc<AppState>, ctx: CallCtx) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(body) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            let err = serde_json::json!(
                {"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}
            );
            let _ = stdout.write_all(format!("{err}\n").as_bytes()).await;
            continue;
        };
        if let Some(resp) = protocol::handle_body(&state, &ctx, &body).await {
            let _ = stdout.write_all(format!("{resp}\n").as_bytes()).await;
            let _ = stdout.flush().await;
        }
    }
}

/// MCP over streamable HTTP: POST JSON-RPC, respond JSON (stateless,
/// json-response mode — parity with FastMCP stateless_http + json_response).
/// The streamable-http router (also used by the e2e tests).
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/mcp", post(mcp_post).get(mcp_get))
        .with_state(state)
}

async fn run_http(state: Arc<AppState>, settings: &config::Settings) {
    let app = router(state);
    let addr = std::net::SocketAddr::from((
        settings
            .host
            .parse()
            .unwrap_or_else(|_| std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
        settings.port,
    ));
    eprintln!("huginn-mcp: listening on {addr} (streamable-http, per-user token auth)");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind HTTP listener");
    // ConnectInfo gives the handler the direct peer address: the only client
    // IP that cannot be forged by the caller, and the key of the auth limiter.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("HTTP server");
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

async fn mcp_get() -> Response {
    // No server-push SSE in stateless json-response mode (parity with the
    // Python server which only accepts POST).
    (
        StatusCode::METHOD_NOT_ALLOWED,
        "use POST for MCP messages (stateless json-response mode)",
    )
        .into_response()
}

async fn mcp_post(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // Client IP: behind a stamping edge proxy (trust_proxy on, and the peer
    // inside the configured proxy networks) the forwarded headers are used;
    // otherwise only the direct peer — never client-supplied headers. The
    // direct peer comes from ConnectInfo (installed by the serve layer).
    let peer_ip = peer
        .as_ref()
        .map(|Extension(ConnectInfo(addr))| addr.ip().to_string());
    let ip = auth::resolve_client_ip(
        state.trust_proxy,
        &state.trusted_proxies,
        header_value(&headers, "x-real-ip"),
        header_value(&headers, "x-forwarded-for"),
        peer_ip.as_deref(),
    );
    // The limiter is keyed by the resolved client IP only when the headers
    // come from an explicitly trusted proxy (trust_proxy on, non-empty proxy
    // list, peer inside it); otherwise by the direct peer, so an untrusted
    // caller cannot buy extra attempts by forging a forwarded IP.
    let limit_key = auth::limiter_key(
        state.trust_proxy,
        &state.trusted_proxies,
        header_value(&headers, "x-real-ip"),
        header_value(&headers, "x-forwarded-for"),
        peer_ip.as_deref(),
    );
    let limit_key = limit_key.as_deref().unwrap_or("unknown");
    if state.auth_limiter.blocked(limit_key).await {
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("content-type", "application/json")
            .header("retry-after", "60")
            .body(Body::from(
                r#"{"error":"too many authentication failures"}"#,
            ))
            .unwrap();
    }
    let auth_header = header_value(&headers, "authorization").unwrap_or("");
    let presented = auth_header
        .strip_prefix("Bearer ")
        .unwrap_or("")
        .to_string();
    if !state.validator.valid(&presented, ip.as_deref()).await {
        state.auth_limiter.record_failure(limit_key).await;
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"error":"unauthorized"}"#))
            .unwrap();
    }
    state.auth_limiter.reset(limit_key).await;

    let bytes = match axum::body::to_bytes(body, 4 << 20).await {
        Ok(b) => b,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, r#"{"error":"invalid body"}"#).into_response();
        }
    };
    let Ok(json_body) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return (StatusCode::BAD_REQUEST, r#"{"error":"invalid json"}"#).into_response();
    };
    let ctx = CallCtx {
        obo_token: Some(presented),
        client_ip: ip,
    };
    match protocol::handle_body(&state, &ctx, &json_body).await {
        Some(resp) => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from(resp.to_string()))
            .unwrap(),
        // Notification(s) only → 202 Accepted with empty body.
        None => Response::builder()
            .status(StatusCode::ACCEPTED)
            .body(Body::empty())
            .unwrap(),
    }
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn state_with_hub(hub_url: String) -> Arc<AppState> {
        let settings = config::Settings {
            hub_url,
            service_token: "svc-token".into(),
            user_token: String::new(),
            transport: "streamable-http".into(),
            host: "127.0.0.1".into(),
            port: 0,
            trust_proxy: false,
            trusted_proxy_cidrs: vec![],
            config_error: None,
        };
        let hub = Arc::new(HubClient::new(&settings));
        Arc::new(AppState {
            hub: hub.clone(),
            validator: Arc::new(TokenValidator::new(hub)),
            // The e2e suite exercises the behind-Caddy flow (stamped headers).
            trust_proxy: true,
            trusted_proxies: vec![],
            auth_limiter: Arc::new(AuthLimiter::new(AUTH_FAILURES_PER_MINUTE)),
        })
    }

    fn rpc(body: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn with_peer(mut req: Request<Body>, peer: &str) -> Request<Body> {
        let addr: SocketAddr = format!("{peer}:12345").parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    #[tokio::test]
    async fn rejects_unauthenticated_requests() {
        let state = state_with_hub("http://127.0.0.1:1".into());
        let resp = router(state)
            .oneshot(rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no token must 401");
    }

    #[tokio::test]
    async fn serves_tools_list_for_valid_token() {
        // Mock hub validating the bearer token at /api/mcp/whoami.
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .and(wiremock::matchers::header(
                "X-MCP-On-Behalf-Of",
                "user-token-1",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"id": "u1", "username": "alice", "role": "operator"}),
            ))
            .mount(&server)
            .await;

        let state = state_with_hub(server.uri());
        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer user-token-1".parse().unwrap());
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["result"]["tools"].as_array().unwrap().len(), 15);
        let names: Vec<&str> = json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(
            names.contains(&"bulk_action"),
            "bulk_action must be exposed"
        );
        for removed in ["browser_enable", "browser_install", "browser_engine_check"] {
            assert!(!names.contains(&removed), "{removed} must not be exposed");
        }
    }

    async fn tools_list_with_role(role: Option<&str>) -> (Vec<String>, usize) {
        let server = wiremock::MockServer::start().await;
        let body = match role {
            Some(role) => serde_json::json!({"id": "u1", "username": "alice", "role": role}),
            None => serde_json::json!({"id": "u1", "username": "alice"}),
        };
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .and(wiremock::matchers::header(
                "X-MCP-On-Behalf-Of",
                "user-token-1",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let state = state_with_hub(server.uri());
        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer user-token-1".parse().unwrap());
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let names: Vec<String> = json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect();
        let whoami_calls = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == "/api/mcp/whoami")
            .count();
        (names, whoami_calls)
    }

    #[tokio::test]
    async fn tools_list_filters_by_role_from_the_auth_cache() {
        let viewer = [
            "list_vms",
            "get_vm_status",
            "list_actions",
            "get_task",
            "wait_for_task",
        ];
        for role in ["viewer", "readonly", "unknown-role", ""] {
            let (names, whoami_calls) = tools_list_with_role(Some(role)).await;
            assert_eq!(
                names.len(),
                viewer.len(),
                "role {role:?} must see the viewer tool set, got {names:?}"
            );
            for tool in viewer {
                assert!(names.contains(&tool.to_string()), "missing {tool}");
            }
            assert!(
                !names.contains(&"execute_command".to_string()),
                "role {role:?} must not see execute_command"
            );
            assert_eq!(whoami_calls, 1, "tools/list must reuse the auth cache");
        }
        let (missing, _) = tools_list_with_role(None).await;
        assert_eq!(missing.len(), viewer.len(), "missing role sees viewer list");

        for role in ["operator", "admin"] {
            let (names, whoami_calls) = tools_list_with_role(Some(role)).await;
            assert_eq!(names.len(), 15, "role {role:?} must see all tools");
            assert!(names.contains(&"execute_command".to_string()));
            assert!(names.contains(&"browser_start".to_string()));
            assert_eq!(whoami_calls, 1, "tools/list must reuse the auth cache");
        }
    }

    #[tokio::test]
    async fn a_hidden_viewer_tool_call_is_still_refused_by_the_hub() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"username": "alice", "role": "readonly"})),
            )
            .mount(&server)
            .await;
        let vm_id = "55555555-5555-5555-5555-555555555555";
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(format!(
                "/api/vms/{vm_id}/commands"
            )))
            .and(wiremock::matchers::header(
                "X-MCP-On-Behalf-Of",
                "user-token-1",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({"detail": "operator privileges required"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let state = state_with_hub(server.uri());
        let mut req = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"execute_command","arguments":{{"vm_id":"{vm_id}","command":"id"}}}}}}"#
        ));
        req.headers_mut()
            .insert("authorization", "Bearer user-token-1".parse().unwrap());
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["result"]["isError"], true);
        let text = json["result"]["content"][0]["text"].as_str().unwrap();
        let out: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(out["error"]["status"], 403);
        assert_eq!(out["error"]["detail"], "operator privileges required");
    }

    #[tokio::test]
    async fn invalid_token_is_denied() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .respond_with(wiremock::ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let state = state_with_hub(server.uri());
        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer bad-token".parse().unwrap());
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn tools_call_is_forwarded_with_obo_and_ip() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/tasks/abc"))
            .and(wiremock::matchers::header(
                "X-MCP-On-Behalf-Of",
                "user-token-1",
            ))
            .and(wiremock::matchers::header("X-Forwarded-For", "203.0.113.7"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"id": "abc", "status": "succeeded"})),
            )
            .mount(&server)
            .await;

        let state = state_with_hub(server.uri());
        let mut req = rpc(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_task","arguments":{"task_id":"abc"}}}"#,
        );
        req.headers_mut()
            .insert("authorization", "Bearer user-token-1".parse().unwrap());
        req.headers_mut()
            .insert("x-real-ip", "203.0.113.7".parse().unwrap());
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let text = json["result"]["content"][0]["text"].as_str().unwrap();
        let out: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(out["status"], "succeeded");
    }

    #[tokio::test]
    async fn a_forged_forwarded_ip_is_dropped_when_the_peer_is_not_a_trusted_proxy() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let mut state = state_with_hub(server.uri());
        Arc::get_mut(&mut state).unwrap().trusted_proxies =
            vec![config::parse_network("172.16.0.0/12").unwrap()];
        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer user-token-1".parse().unwrap());
        req.headers_mut()
            .insert("x-real-ip", "1.2.3.4".parse().unwrap());
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // The forged header never reached the hub.
        let reqs = server.received_requests().await.unwrap();
        assert!(
            reqs.iter().all(|r| {
                r.headers
                    .get("x-forwarded-for")
                    .map(|v| v != "1.2.3.4")
                    .unwrap_or(true)
            }),
            "the forged client IP must not be forwarded to the hub"
        );
    }

    #[tokio::test]
    async fn repeated_auth_failures_are_throttled() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .respond_with(wiremock::ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let mut state = state_with_hub(server.uri());
        Arc::get_mut(&mut state).unwrap().auth_limiter = Arc::new(AuthLimiter::new(2));

        for _ in 0..2 {
            let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
            req.headers_mut()
                .insert("authorization", "Bearer bad-token".parse().unwrap());
            let resp = router(state.clone()).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        // The third attempt is refused without even reaching the hub.
        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer bad-token".parse().unwrap());
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn trusted_proxy_limiter_isolates_clients_by_forwarded_ip() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .respond_with(wiremock::ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let mut state = state_with_hub(server.uri());
        {
            let state = Arc::get_mut(&mut state).unwrap();
            state.trusted_proxies = vec![config::parse_network("172.16.0.0/12").unwrap()];
        }

        for _ in 0..AUTH_FAILURES_PER_MINUTE {
            let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
            req.headers_mut()
                .insert("authorization", "Bearer bad-token".parse().unwrap());
            req.headers_mut()
                .insert("x-real-ip", "203.0.113.1".parse().unwrap());
            let req = with_peer(req, "172.18.0.5");
            let resp = router(state.clone()).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer bad-token".parse().unwrap());
        req.headers_mut()
            .insert("x-real-ip", "203.0.113.1".parse().unwrap());
        let req = with_peer(req, "172.18.0.5");
        let resp = router(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // Another client behind the same trusted proxy still gets a 401.
        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer bad-token".parse().unwrap());
        req.headers_mut()
            .insert("x-real-ip", "203.0.113.2".parse().unwrap());
        let req = with_peer(req, "172.18.0.5");
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn empty_trusted_proxy_list_cannot_be_bypassed_with_x_forwarded_for() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/mcp/whoami"))
            .respond_with(wiremock::ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let mut state = state_with_hub(server.uri());
        Arc::get_mut(&mut state).unwrap().auth_limiter = Arc::new(AuthLimiter::new(2));

        for i in 0..2 {
            let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
            req.headers_mut()
                .insert("authorization", "Bearer bad-token".parse().unwrap());
            req.headers_mut().insert(
                "x-forwarded-for",
                format!("203.0.113.{}", i + 1).parse().unwrap(),
            );
            let req = with_peer(req, "172.18.0.5");
            let resp = router(state.clone()).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        // A fresh X-Forwarded-For value does not reset the limiter key.
        let mut req = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        req.headers_mut()
            .insert("authorization", "Bearer bad-token".parse().unwrap());
        req.headers_mut()
            .insert("x-forwarded-for", "203.0.113.99".parse().unwrap());
        let req = with_peer(req, "172.18.0.5");
        let resp = router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}
