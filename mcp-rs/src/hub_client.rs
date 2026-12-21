//! Typed façade over the hub REST API. Mirrors mcp/app/hub_client.py:
//! every call forwards the end-user identity (on-behalf-of) and the
//! originating client IP so actions are attributed and audited correctly.

use crate::config::Settings;
use reqwest::Method;
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Total time one MCP tool call may spend talking to the hub.
pub const CALL_DEADLINE_SECONDS: u64 = 90;
/// Concurrent MCP tool calls allowed for one per-user token.
pub const MAX_CONCURRENT_CALLS_PER_TOKEN: usize = 4;

tokio::task_local! {
    static CALL_DEADLINE: tokio::time::Instant;
}

pub fn has_call_deadline() -> bool {
    CALL_DEADLINE.try_with(|_| ()).is_ok()
}

/// Run `future` under the global call deadline, unless an outer call already
/// installed one.
pub async fn scope_call_deadline<F: Future>(deadline: Duration, future: F) -> F::Output {
    if has_call_deadline() {
        future.await
    } else {
        let at = tokio::time::Instant::now() + deadline;
        CALL_DEADLINE.scope(at, future).await
    }
}

/// Remaining time before the global call deadline, or `None` outside a call.
pub fn remaining_call_budget() -> Option<Duration> {
    CALL_DEADLINE
        .try_with(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
        .ok()
}

/// Per-token semaphore for concurrent tool calls. Permits are RAII and free
/// their counter on drop, even on cancellation or panic.
#[derive(Debug)]
struct CallLimiter {
    counts: Mutex<HashMap<String, usize>>,
    max_per_token: usize,
}

impl CallLimiter {
    fn new(max_per_token: usize) -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
            max_per_token,
        }
    }

    fn try_acquire(self: &Arc<Self>, token_key: &str) -> Result<CallPermit, usize> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let current = counts.get(token_key).copied().unwrap_or(0);
        if current >= self.max_per_token {
            return Err(self.max_per_token);
        }
        counts.insert(token_key.to_owned(), current + 1);
        drop(counts);
        Ok(CallPermit {
            limiter: Arc::clone(self),
            token_key: token_key.to_owned(),
        })
    }
}

/// RAII slot for one in-flight MCP call of a token.
#[derive(Debug)]
pub struct CallPermit {
    limiter: Arc<CallLimiter>,
    token_key: String,
}

impl Drop for CallPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(current) = counts.get_mut(&self.token_key) {
            *current = current.saturating_sub(1);
            if *current == 0 {
                counts.remove(&self.token_key);
            }
        }
    }
}

pub struct HubClient {
    base_url: String,
    service_token: String,
    http: reqwest::Client,
    call_limiter: Arc<CallLimiter>,
    call_deadline: Duration,
}

/// Error surfaced from the hub (status + detail).
#[derive(Debug, Clone)]
pub struct HubError {
    pub status_code: u16,
    pub detail: String,
    /// Seconds to wait before retrying a 429 (1-3600, 60 when absent/unreadable).
    pub retry_after_seconds: Option<u64>,
}

/// Per-request identity forwarded to the hub.
#[derive(Clone, Default)]
pub struct CallCtx {
    pub obo_token: Option<String>,
    pub client_ip: Option<String>,
}

impl std::fmt::Debug for CallCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallCtx")
            .field("obo_token", &self.obo_token.as_ref().map(|_| "<redacted>"))
            .field("client_ip", &self.client_ip)
            .finish()
    }
}

impl HubClient {
    pub fn new(settings: &Settings) -> Self {
        Self::with_limits(
            settings,
            MAX_CONCURRENT_CALLS_PER_TOKEN,
            Duration::from_secs(CALL_DEADLINE_SECONDS),
        )
    }

    pub fn with_limits(
        settings: &Settings,
        max_concurrent_calls: usize,
        call_deadline: Duration,
    ) -> Self {
        Self {
            base_url: settings.hub_url.trim_end_matches('/').to_string(),
            service_token: settings.service_token.clone(),
            http: reqwest::Client::builder()
                .timeout(crate::config::HUB_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest client"),
            call_limiter: Arc::new(CallLimiter::new(max_concurrent_calls.max(1))),
            call_deadline,
        }
    }

    pub fn call_deadline(&self) -> Duration {
        self.call_deadline
    }

    pub fn max_concurrent_calls(&self) -> usize {
        self.call_limiter.max_per_token
    }

    /// Reserve one concurrent-call slot for `token_key`, or return the limit
    /// when the token is already at its cap.
    pub fn try_acquire_call(&self, token_key: &str) -> Result<CallPermit, usize> {
        self.call_limiter.try_acquire(token_key)
    }

    /// `GET /api/mcp/whoami` — validates a presented per-user MCP token.
    pub async fn whoami(
        &self,
        presented: &str,
        client_ip: Option<&str>,
    ) -> Result<Value, HubError> {
        let mut headers = vec![
            (
                "X-MCP-Service-Token".to_string(),
                self.service_token.clone(),
            ),
            ("X-MCP-On-Behalf-Of".to_string(), presented.to_string()),
        ];
        if let Some(ip) = client_ip {
            headers.push(("X-Forwarded-For".to_string(), ip.to_string()));
        }
        self.request_with_timeout(
            Method::GET,
            "/api/mcp/whoami",
            None,
            &headers,
            false,
            crate::config::WHOAMI_TIMEOUT,
        )
        .await
    }

    pub async fn list_vms(&self, ctx: &CallCtx, state: Option<&str>) -> Result<Value, HubError> {
        let path = match state {
            Some(s) => format!("/api/vms?state={s}"),
            None => "/api/vms".to_string(),
        };
        self.get(ctx, &path).await
    }

    pub async fn get_vm(&self, ctx: &CallCtx, vm_id: &str) -> Result<Value, HubError> {
        self.get(ctx, &format!("/api/vms/{}", encode_segment(vm_id)?))
            .await
    }

    pub async fn execute_action(
        &self,
        ctx: &CallCtx,
        vm_id: &str,
        action: &str,
        params: &HashMap<String, String>,
    ) -> Result<Value, HubError> {
        // The task is created without the hub-side wait (that would hold this
        // request for the hub's 30 s window, which is exactly the client's
        // own timeout); the MCP waits on the task itself — see `wait_task`.
        let body = serde_json::json!({"action": action, "params": params});
        self.post(
            ctx,
            &format!("/api/vms/{}/actions", encode_segment(vm_id)?),
            &body,
        )
        .await
    }

    pub async fn bulk_action(
        &self,
        ctx: &CallCtx,
        vm_ids: &[String],
        action: &str,
        params: &HashMap<String, String>,
    ) -> Result<Value, HubError> {
        let body = serde_json::json!({
            "vm_ids": vm_ids,
            "action": action,
            "params": params,
        });
        self.post(ctx, "/api/vms/bulk/actions", &body).await
    }

    pub async fn execute_command(
        &self,
        ctx: &CallCtx,
        vm_id: &str,
        command: &str,
    ) -> Result<Value, HubError> {
        let body = serde_json::json!({"command": command});
        self.post(
            ctx,
            &format!("/api/vms/{}/commands", encode_segment(vm_id)?),
            &body,
        )
        .await
    }

    /// `POST /api/vms/{vm_id}/browser` — run a headless-browser step sequence
    /// (task type `browser`). The task is created and returned right away
    /// (202); the MCP waits on it separately (see `wait_task`), so this
    /// request never holds a connection open for the whole run.
    pub async fn execute_browser(
        &self,
        ctx: &CallCtx,
        vm_id: &str,
        steps: Value,
        timeout: u64,
    ) -> Result<Value, HubError> {
        let body = serde_json::json!({"steps": steps, "timeout": timeout});
        // Cap the window defensively (the tools validate 1-300).
        let budget = Duration::from_secs(timeout.min(300) + 30);
        let headers = ctx_headers(ctx);
        self.request_with_timeout(
            Method::POST,
            &format!("/api/vms/{}/browser", encode_segment(vm_id)?),
            Some(&body),
            &headers,
            true,
            budget,
        )
        .await
    }

    pub async fn trigger_update(&self, ctx: &CallCtx, vm_id: &str) -> Result<Value, HubError> {
        self.post(
            ctx,
            &format!("/api/vms/{}/update", encode_segment(vm_id)?),
            &Value::Null,
        )
        .await
    }

    pub async fn list_actions(&self, ctx: &CallCtx) -> Result<Value, HubError> {
        self.get(ctx, "/api/actions").await
    }

    pub async fn get_task(&self, ctx: &CallCtx, task_id: &str) -> Result<Value, HubError> {
        self.get(ctx, &format!("/api/tasks/{}", encode_segment(task_id)?))
            .await
    }

    pub async fn wait_task(
        &self,
        ctx: &CallCtx,
        task_id: &str,
        timeout: u64,
    ) -> Result<Value, HubError> {
        // The hub holds the request up to 300s server-side; the default 30s
        // client timeout cut the wait with a transport error and pushed agents
        // back to busy-polling. Allow the full server-side window + slack.
        let timeout = timeout.min(300);
        let path = format!(
            "/api/tasks/{}/wait?timeout={timeout}",
            encode_segment(task_id)?
        );
        let headers = ctx_headers(ctx);
        self.request_with_timeout(
            Method::GET,
            &path,
            None,
            &headers,
            true,
            Duration::from_secs(timeout + 5),
        )
        .await
    }

    pub async fn get_audit_log(
        &self,
        ctx: &CallCtx,
        vm_id: Option<&str>,
        event_type: Option<&str>,
        limit: u64,
    ) -> Result<Value, HubError> {
        let mut params = vec![format!("limit={limit}")];
        if let Some(v) = vm_id {
            params.push(format!("vm_id={v}"));
        }
        if let Some(e) = event_type {
            params.push(format!("event_type={e}"));
        }
        self.get(ctx, &format!("/api/audit?{}", params.join("&")))
            .await
    }

    async fn get(&self, ctx: &CallCtx, path: &str) -> Result<Value, HubError> {
        self.request(Method::GET, path, None, &ctx_headers(ctx), true)
            .await
    }

    async fn post(&self, ctx: &CallCtx, path: &str, body: &Value) -> Result<Value, HubError> {
        self.request(Method::POST, path, Some(body), &ctx_headers(ctx), true)
            .await
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        extra_headers: &[(String, String)],
        send_service_token: bool,
    ) -> Result<Value, HubError> {
        self.request_with_timeout(
            method,
            path,
            body,
            extra_headers,
            send_service_token,
            crate::config::HUB_TIMEOUT,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_with_timeout(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        extra_headers: &[(String, String)],
        send_service_token: bool,
        timeout: std::time::Duration,
    ) -> Result<Value, HubError> {
        let deadline_budget = remaining_call_budget();
        let deadline_bound = deadline_budget.is_some();
        let deadline_capped = deadline_budget.is_some_and(|remaining| remaining <= timeout);
        let effective_timeout = match deadline_budget {
            Some(remaining) if remaining.is_zero() => {
                return Err(HubError {
                    status_code: 504,
                    detail: "MCP call deadline exceeded; split the work into smaller calls"
                        .to_string(),
                    retry_after_seconds: None,
                });
            }
            Some(remaining) => timeout.min(remaining),
            None => timeout,
        };
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base_url))
            .timeout(effective_timeout);
        if send_service_token {
            req = req.header("X-MCP-Service-Token", &self.service_token);
        }
        for (k, v) in extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(b) = body {
            if !b.is_null() {
                req = req.json(b);
            }
        }
        let resp = req.send().await.map_err(|e| {
            let deadline_expired = deadline_bound
                && (remaining_call_budget().is_some_and(|remaining| remaining.is_zero())
                    || (deadline_capped && e.is_timeout()));
            if deadline_expired {
                HubError {
                    status_code: 504,
                    detail: "MCP call deadline exceeded; split the work into smaller calls"
                        .to_string(),
                    retry_after_seconds: None,
                }
            } else {
                HubError {
                    status_code: 0,
                    detail: e.to_string(),
                    retry_after_seconds: None,
                }
            }
        })?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let detail = if location.is_empty() {
                format!("hub returned a redirect (HTTP {status}); redirects are disabled")
            } else {
                format!(
                    "hub returned a redirect (HTTP {status}) to {location}; redirects are disabled"
                )
            };
            return Err(HubError {
                status_code: status,
                detail,
                retry_after_seconds: None,
            });
        }
        if status >= 400 {
            let retry_after_seconds = (status == 429).then(|| parse_retry_after(&resp));
            let text = resp.text().await.unwrap_or_default();
            let detail = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_string))
                .unwrap_or(text);
            return Err(HubError {
                status_code: status,
                detail,
                retry_after_seconds,
            });
        }
        if status == 204 {
            return Ok(Value::Null);
        }
        let text = resp.text().await.unwrap_or_default();
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| HubError {
            status_code: status,
            detail: e.to_string(),
            retry_after_seconds: None,
        })
    }
}

/// Percent-encode one URL path segment (unreserved characters are kept).
/// Empty and dot segments are refused: `.` / `..` (or an encoded form) would
/// let a hostile id climb to another hub route with the service token.
fn encode_segment(segment: &str) -> Result<String, HubError> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(HubError {
            status_code: 0,
            detail: format!(
                "invalid resource id {segment:?}: must not be empty or a dot path segment"
            ),
            retry_after_seconds: None,
        });
    }
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    Ok(out)
}

fn parse_retry_after(resp: &reqwest::Response) -> u64 {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|n| (1..=3600).contains(n))
        .unwrap_or(60)
}

fn ctx_headers(ctx: &CallCtx) -> Vec<(String, String)> {
    let mut h = Vec::new();
    if let Some(t) = &ctx.obo_token {
        h.push(("X-MCP-On-Behalf-Of".to_string(), t.clone()));
    }
    if let Some(ip) = &ctx.client_ip {
        h.push(("X-Forwarded-For".to_string(), ip.clone()));
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_settings(hub_url: String) -> Settings {
        Settings {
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

    #[tokio::test]
    async fn ids_are_percent_encoded_as_one_path_segment() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/evil"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let hub = HubClient::new(&test_settings(server.uri()));
        let result = hub.get_vm(&CallCtx::default(), "../evil").await;
        let reqs = server.received_requests().await.unwrap();
        assert!(
            reqs.iter().all(|r| r.url.path() == "/api/vms/..%2Fevil"),
            "the id must stay one encoded path segment: {:?}",
            reqs.iter().map(|r| r.url.path()).collect::<Vec<_>>()
        );
        assert!(result.is_err(), "the encoded path must not match /api/evil");
    }

    #[test]
    fn encode_segment_rejects_empty_and_dot_segments_but_keeps_valid_ids() {
        for bad in ["", ".", ".."] {
            assert!(
                encode_segment(bad).is_err(),
                "segment {bad:?} must be rejected"
            );
        }
        for ok in ["a.b", "..a", "550e8400-e29b-41d4-a716-446655440000"] {
            assert_eq!(encode_segment(ok).unwrap(), ok);
        }
    }

    #[tokio::test]
    async fn dot_segment_id_is_rejected_before_any_hub_request() {
        let server = MockServer::start().await;
        let hub = HubClient::new(&test_settings(server.uri()));
        let err = hub.get_vm(&CallCtx::default(), "..").await.unwrap_err();
        assert!(
            !err.detail.is_empty(),
            "the rejection must carry a clear detail for the agent: {err:?}"
        );
        let reqs = server.received_requests().await.unwrap();
        assert!(
            reqs.is_empty(),
            "the hub must receive no request for a dot segment, got {}",
            reqs.len()
        );
    }

    #[tokio::test]
    async fn client_does_not_follow_redirects() {
        let hub = MockServer::start().await;
        let target = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/vms"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/steal", target.uri())),
            )
            .mount(&hub)
            .await;
        let client = HubClient::new(&test_settings(hub.uri()));
        let ctx = CallCtx {
            obo_token: Some("tok".into()),
            client_ip: Some("203.0.113.1".into()),
        };
        let err = client.list_vms(&ctx, None).await.unwrap_err();
        assert!(
            err.detail.to_lowercase().contains("redirect"),
            "a redirect must produce a clear error: {err:?}"
        );
        let reqs = target.received_requests().await.unwrap();
        assert!(
            reqs.is_empty(),
            "redirect target must receive no request, got {}",
            reqs.len()
        );
    }
}
