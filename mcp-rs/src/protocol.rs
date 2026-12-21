//! JSON-RPC 2.0 + MCP message handling (initialize, ping, tools/list,
//! tools/call). Stateless: every request is handled independently.

use crate::hub_client::{CallCtx, HubClient};
use crate::tools;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub const PROTOCOL_VERSION: &str = "2025-03-26";

pub struct AppState {
    pub hub: Arc<HubClient>,
    pub validator: Arc<crate::auth::TokenValidator>,
    /// Forwarded-IP headers are honored only behind a stamping edge proxy.
    pub trust_proxy: bool,
    /// Networks of the proxies allowed to stamp the forwarded-IP headers. An
    /// empty list means "trust the headers from any peer" (legacy).
    pub trusted_proxies: Vec<(std::net::IpAddr, u32)>,
    /// Throttle on repeated authentication failures (per direct peer).
    pub auth_limiter: Arc<crate::auth::AuthLimiter>,
}

fn error_obj(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message}
    })
}

fn result_obj(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// Handles a single JSON-RPC message. Returns None for notifications
/// (no response), matching the spec.
pub async fn handle_message(state: &AppState, ctx: &CallCtx, msg: &Value) -> Option<Value> {
    if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(error_obj(
            msg.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "invalid request",
        ));
    }
    let id = msg.get("id").cloned();
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        // A message without a method and with an id is invalid.
        return Some(error_obj(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request",
        ));
    };
    let Some(id) = id else {
        return None; // notification — never answered
    };
    let params = msg
        .get("params")
        .cloned()
        .unwrap_or(Value::Object(Default::default()));

    match method {
        "initialize" => {
            // Echo the client's requested protocol version when provided, as
            // most servers do for compatibility.
            let version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(PROTOCOL_VERSION)
                .to_string();
            Some(result_obj(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "Huginn", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": tools::INSTRUCTIONS,
                }),
            ))
        }
        "ping" => Some(result_obj(id, json!({}))),
        "tools/list" => {
            // Display-only filtering: the hub still enforces every call. The
            // role comes from the existing auth cache (no extra hub call); an
            // unknown role sees the viewer list.
            let role = match ctx.obo_token.as_deref() {
                Some(token) => {
                    state
                        .validator
                        .cached_role(token, ctx.client_ip.as_deref())
                        .await
                }
                None => None,
            };
            Some(result_obj(
                id,
                json!({"tools": tools::tool_definitions_for_role(role.as_deref())}),
            ))
        }
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty() {
                return Some(error_obj(id, -32602, "missing tool name"));
            }
            let token_key = ctx.obo_token.as_deref().unwrap_or("");
            let _permit = match state.hub.try_acquire_call(token_key) {
                Ok(permit) => permit,
                Err(max) => {
                    let error = json!({
                        "error": {
                            "status": 429,
                            "detail": format!(
                                "too many concurrent MCP calls for this token (max {max}); \
                                 wait for a running call to finish"
                            ),
                            "retry_after_seconds": 1,
                        }
                    });
                    return Some(result_obj(
                        id,
                        json!({
                            "content": [{"type": "text", "text": error.to_string()}],
                            "isError": true,
                        }),
                    ));
                }
            };
            let args: HashMap<String, Value> = params
                .get("arguments")
                .and_then(Value::as_object)
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            let result = tools::call_tool(state.hub.clone(), ctx, name, &args).await;
            // A structured tool error dict is returned as content with
            // isError=true, like FastMCP's error mapping.
            let is_error = result.get("error").is_some();
            Some(result_obj(
                id,
                json!({
                    "content": [{"type": "text", "text": result.to_string()}],
                    "isError": is_error,
                }),
            ))
        }
        other => Some(error_obj(id, -32601, &format!("method not found: {other}"))),
    }
}

/// Handles a parsed body that may be a single message or a batch.
pub async fn handle_body(state: &AppState, ctx: &CallCtx, body: &Value) -> Option<Value> {
    let deadline = state.hub.call_deadline();
    crate::hub_client::scope_call_deadline(deadline, handle_body_inner(state, ctx, body)).await
}

async fn handle_body_inner(state: &AppState, ctx: &CallCtx, body: &Value) -> Option<Value> {
    match body {
        Value::Array(items) => {
            // A 4 MiB body can pack ~40k messages; each may hit the hub
            // (slow tools, 300s waits) — bound the batch.
            const MAX_BATCH: usize = 32;
            if items.len() > MAX_BATCH {
                return Some(error_obj(
                    Value::Null,
                    -32600,
                    &format!("batch too large: {} items (max {MAX_BATCH})", items.len()),
                ));
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(resp) = handle_message(state, ctx, item).await {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                None // batch of notifications only
            } else {
                Some(Value::Array(responses))
            }
        }
        other => handle_message(state, ctx, other).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> AppState {
        let settings = crate::config::Settings {
            hub_url: "http://127.0.0.1:1".into(),
            service_token: "svc".into(),
            user_token: String::new(),
            transport: "stdio".into(),
            host: "127.0.0.1".into(),
            port: 0,
            trust_proxy: false,
            trusted_proxy_cidrs: vec![],
            config_error: None,
        };
        AppState {
            hub: Arc::new(HubClient::new(&settings)),
            validator: Arc::new(crate::auth::TokenValidator::new(Arc::new(HubClient::new(
                &settings,
            )))),
            trust_proxy: false,
            trusted_proxies: vec![],
            auth_limiter: Arc::new(crate::auth::AuthLimiter::new(30)),
        }
    }

    #[tokio::test]
    async fn initialize_and_lists_tools() {
        let s = state();
        let ctx = CallCtx::default();
        let init = serde_json::from_str::<Value>(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .unwrap();
        let resp = handle_message(&s, &ctx, &init).await.unwrap();
        assert_eq!(resp["result"]["serverInfo"]["name"], "Huginn");

        let list =
            serde_json::from_str::<Value>(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
                .unwrap();
        let resp = handle_message(&s, &ctx, &list).await.unwrap();
        let tools_arr = resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools_arr.len(), 5, "unknown role sees the viewer tools");
        let names: Vec<&str> = tools_arr
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "list_vms",
            "get_vm_status",
            "list_actions",
            "get_task",
            "wait_for_task",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
        for hidden in ["execute_action", "execute_command", "browser_start"] {
            assert!(!names.contains(&hidden), "{hidden} must stay hidden");
        }
        for removed in ["browser_enable", "browser_install", "browser_engine_check"] {
            assert!(!names.contains(&removed), "{removed} must not be exposed");
        }
    }

    #[tokio::test]
    async fn hub_429_is_returned_as_a_tool_error_with_retry_after() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/vms"))
            .respond_with(
                wiremock::ResponseTemplate::new(429)
                    .insert_header("Retry-After", "7")
                    .set_body_json(serde_json::json!({
                        "detail": "rate limit exceeded; slow down"
                    })),
            )
            .mount(&server)
            .await;
        let settings = crate::config::Settings {
            hub_url: server.uri(),
            service_token: "svc".into(),
            user_token: String::new(),
            transport: "stdio".into(),
            host: "127.0.0.1".into(),
            port: 0,
            trust_proxy: false,
            trusted_proxy_cidrs: vec![],
            config_error: None,
        };
        let s = AppState {
            hub: Arc::new(HubClient::new(&settings)),
            validator: Arc::new(crate::auth::TokenValidator::new(Arc::new(HubClient::new(
                &settings,
            )))),
            trust_proxy: false,
            trusted_proxies: vec![],
            auth_limiter: Arc::new(crate::auth::AuthLimiter::new(30)),
        };
        let ctx = CallCtx::default();
        let call = serde_json::from_str::<Value>(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_vms","arguments":{}}}"#,
        )
        .unwrap();
        let resp = handle_message(&s, &ctx, &call).await.unwrap();
        assert_eq!(resp["result"]["isError"], true);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["error"]["status"], 429);
        assert_eq!(parsed["error"]["retry_after_seconds"], 7);
    }

    #[tokio::test]
    async fn notifications_get_no_response() {
        let s = state();
        let ctx = CallCtx::default();
        let n = serde_json::from_str::<Value>(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .unwrap();
        assert!(handle_message(&s, &ctx, &n).await.is_none());
    }

    #[tokio::test]
    async fn unknown_method_errors() {
        let s = state();
        let ctx = CallCtx::default();
        let m =
            serde_json::from_str::<Value>(r#"{"jsonrpc":"2.0","id":9,"method":"nope"}"#).unwrap();
        let resp = handle_message(&s, &ctx, &m).await.unwrap();
        assert_eq!(resp["error"]["code"], -32601);
    }

    fn settings_for(hub_url: String) -> crate::config::Settings {
        crate::config::Settings {
            hub_url,
            service_token: "svc".into(),
            user_token: String::new(),
            transport: "stdio".into(),
            host: "127.0.0.1".into(),
            port: 0,
            trust_proxy: false,
            trusted_proxy_cidrs: vec![],
            config_error: None,
        }
    }

    fn state_with_hub(hub: Arc<HubClient>) -> AppState {
        AppState {
            hub: hub.clone(),
            validator: Arc::new(crate::auth::TokenValidator::new(hub)),
            trust_proxy: false,
            trusted_proxies: vec![],
            auth_limiter: Arc::new(crate::auth::AuthLimiter::new(30)),
        }
    }

    #[tokio::test]
    async fn concurrent_calls_are_capped_per_token() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/vms"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([]))
                    .set_delay(std::time::Duration::from_millis(200)),
            )
            .mount(&server)
            .await;
        let hub = Arc::new(HubClient::with_limits(
            &settings_for(server.uri()),
            1,
            std::time::Duration::from_secs(5),
        ));
        let s = Arc::new(state_with_hub(hub));
        let msg: Value = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_vms","arguments":{}}}"#,
        )
        .unwrap();
        let ctx_a = CallCtx {
            obo_token: Some("token-a".into()),
            client_ip: None,
        };
        let ctx_b = ctx_a.clone();
        let first = {
            let s = Arc::clone(&s);
            let msg = msg.clone();
            tokio::spawn(async move { handle_message(&s, &ctx_a, &msg).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let second = handle_message(&s, &ctx_b, &msg).await.unwrap();
        let text = second["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["error"]["status"], 429);
        assert!(
            parsed["error"]["detail"]
                .as_str()
                .unwrap()
                .contains("concurrent"),
            "{parsed}"
        );
        let first = first.await.unwrap().unwrap();
        assert!(!first["result"]["isError"].as_bool().unwrap_or(false));
        // After the first call ends its slot is released.
        let third = handle_message(&s, &ctx_b, &msg).await.unwrap();
        assert!(!third["result"]["isError"].as_bool().unwrap_or(false));
    }

    #[tokio::test]
    async fn global_deadline_is_reported_clearly() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/vms"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([]))
                    .set_delay(std::time::Duration::from_millis(500)),
            )
            .mount(&server)
            .await;
        let hub = Arc::new(HubClient::with_limits(
            &settings_for(server.uri()),
            4,
            std::time::Duration::from_millis(100),
        ));
        let s = state_with_hub(hub);
        let ctx = CallCtx::default();
        let call: Value = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_vms","arguments":{}}}"#,
        )
        .unwrap();
        let resp = handle_message(&s, &ctx, &call).await.unwrap();
        assert_eq!(resp["result"]["isError"], true);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["error"]["status"], 504, "{parsed}");
        assert!(
            parsed["error"]["detail"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains("deadline"),
            "{parsed}"
        );
    }

    #[tokio::test]
    async fn a_created_task_keeps_its_id_when_the_deadline_cuts_the_wait() {
        let server = wiremock::MockServer::start().await;
        let vm = "11111111-1111-1111-1111-111111111111";
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(format!("/api/vms/{vm}/actions")))
            .respond_with(
                wiremock::ResponseTemplate::new(202).set_body_json(serde_json::json!({
                    "id": "task-keep",
                    "vm_id": vm,
                    "type": "action",
                    "action_name": "status",
                    "status": "pending",
                })),
            )
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/tasks/task-keep/wait"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "id": "task-keep",
                        "status": "succeeded",
                        "stdout": "done",
                    }))
                    .set_delay(std::time::Duration::from_millis(500)),
            )
            .mount(&server)
            .await;
        let hub = Arc::new(HubClient::with_limits(
            &settings_for(server.uri()),
            4,
            std::time::Duration::from_millis(120),
        ));
        let s = state_with_hub(hub.clone());
        let ctx = CallCtx::default();
        let call: Value = serde_json::from_str(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"execute_action","arguments":{{"vm_id":"{vm}","action":"status"}}}}}}"#
        ))
        .unwrap();
        let resp = handle_message(&s, &ctx, &call).await.unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            parsed["id"], "task-keep",
            "a task already created keeps its id on a deadline-cut wait: {parsed}"
        );
        assert_eq!(parsed["status"], "pending");
    }
}
