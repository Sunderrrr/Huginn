//! `POST /api/worker/enroll` — token-authenticated worker registration.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, OriginalUri, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::DbError;
use crate::error::ApiError;
use crate::models::audit::AuditNew;
use crate::models::enrollment::EnrollVmParams;
use crate::models::task::ActionTaskNew;
use crate::models::{ActorType, VMState, WorkerArch};

use super::{
    client_ip, db_err, enforce_body_size, enforce_tls, read_json_body, validate_ip_literal,
    validate_os_info, WorkerState,
};

/// `WorkerEnrollRequest`.
#[derive(Debug, Clone, Deserialize)]
pub struct WorkerEnrollRequest {
    pub token: String,
    pub name: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    pub arch: WorkerArch,
    #[serde(default)]
    pub os_info: serde_json::Value,
    #[serde(default)]
    pub worker_version: Option<String>,
    /// Advisory opt-in: the hub auto-queues a `browser_install` task after
    /// enrollment only when the ENROLLMENT TOKEN allows it (the server-side
    /// policy). This flag never enables the capability on its own.
    #[serde(default)]
    pub install_browser: Option<bool>,
}

impl WorkerEnrollRequest {
    /// The pydantic field validators of `WorkerEnrollRequest`.
    fn validate(&self) -> Result<(), ApiError> {
        let check_len = |field: &str, value: &Option<String>, max: usize| -> Result<(), ApiError> {
            if let Some(v) = value {
                if v.chars().count() > max {
                    return Err(ApiError::unprocessable_entity(format!(
                        "{field} must be at most {max} characters"
                    )));
                }
            }
            Ok(())
        };
        if self.name.chars().count() > 255 {
            return Err(ApiError::unprocessable_entity(
                "name must be at most 255 characters",
            ));
        }
        crate::models::vm::validate_vm_name(&self.name)?;
        check_len("hostname", &self.hostname, 255)?;
        check_len("ip_address", &self.ip_address, 64)?;
        check_len("worker_version", &self.worker_version, 64)?;
        if let Some(ip) = &self.ip_address {
            validate_ip_literal(ip)?;
        }
        // `os_info` is optional in the Python schema: validate only when sent.
        if !self.os_info.is_null() {
            validate_os_info(&self.os_info)?;
        }
        Ok(())
    }
}

/// `WorkerEnrollResponse` (201).
#[derive(Debug, Clone, Serialize)]
pub struct WorkerEnrollResponse {
    pub worker_id: Uuid,
    /// Per-worker secret, delivered once over TLS at enrollment.
    pub worker_secret: String,
    pub state: String,
}

/// `POST /api/worker/enroll` — authenticate with the enrollment token and
/// register a new worker (201 with the one-time per-worker secret).
pub(super) async fn enroll(
    State(state): State<WorkerState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    body: axum::body::Body,
) -> Result<impl IntoResponse, ApiError> {
    enforce_tls(&headers, &uri, &state.config)?;
    let peer = peer.map(|Extension(ConnectInfo(addr))| addr);
    let ip = client_ip(&headers, &state.config, peer);
    // Minimal rate limit on the unauthenticated token endpoint (per client IP).
    let rate_key = ip.as_deref().unwrap_or("unknown");
    if !state.enroll_limiter.allow(rate_key) {
        let retry_after = state.enroll_limiter.retry_after_seconds(rate_key);
        return Err(
            ApiError::too_many_requests("rate limit exceeded; slow down")
                .with_retry_after(retry_after),
        );
    }
    enforce_body_size(&headers, state.config.max_body_bytes)?;
    let body: WorkerEnrollRequest = read_json_body(body, state.config.max_body_bytes).await?;
    body.validate()?;

    let ip_address = body.ip_address.clone().or_else(|| ip.clone());
    let worker_secret = crate::security::generate_secret();
    let params = EnrollVmParams {
        name: body.name.clone(),
        hostname: body.hostname.clone(),
        ip_address,
        arch: body.arch,
        os_info: body.os_info.clone(),
        worker_version: body.worker_version.clone(),
        worker_secret_hash: state.security.hash_secret(&worker_secret),
    };
    let token_hash = state.security.hash_secret(&body.token);
    // Consume one token use + register the VM atomically. Bad tokens surface as
    // `DbError::Invalid("invalid or expired enrollment token")` → 401, exactly
    // like `enrollment_service.EnrollmentError` in the Python handler.
    let outcome = match crate::models::enrollment::create_vm_on_enroll(
        &state.pool,
        &token_hash,
        params,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(DbError::Invalid(detail)) => return Err(ApiError::unauthorized(detail)),
        Err(e) => return Err(db_err(e)),
    };
    let vm = outcome.vm;
    let auto_approved = vm.state == VMState::Active;
    let auto_approve_ignored = outcome.token.auto_approve_ignored();

    // Auto-queue a browser_install task when the ENROLLMENT TOKEN permits it
    // — only effective for auto-approved VMs, since the worker must be able
    // to poll. Best-effort: never fail the enrollment.
    //
    // The token's `install_browser` flag is the server-side policy: the
    // request body can never enable a capability the admin did not grant on
    // the token (an OR here would let any enrolling client force the hub to
    // download and install the ~70 MiB engine). The request flag stays in the
    // wire schema for compatibility, but it is advisory only.
    let install_browser = outcome.token.install_browser;
    if body.install_browser == Some(true) && !install_browser {
        tracing::warn!(
            "enrollment asked for the browser engine but the token does not allow it: vm {}",
            vm.id
        );
    }
    let mut browser_install_detail: Option<serde_json::Value> = None;
    if auto_approved && install_browser {
        // Use the approved pin as-is — enrollment never runs a release check.
        match crate::models::setting::get_settings_row(&state.pool).await {
            Ok(Some(settings)) if !settings.browser_engine_version.is_empty() => {
                let version = settings.browser_engine_version.clone();
                let task = crate::models::task::create_browser_install_task(
                    &state.pool,
                    crate::models::task::BrowserInstallTaskNew {
                        vm_id: vm.id,
                        version: settings.browser_engine_version.clone(),
                        sha256: serde_json::json!({
                            "amd64": settings.browser_engine_sha256_amd64,
                            "arm64": settings.browser_engine_sha256_arm64,
                        }),
                        created_by: "system:auto-enroll".to_owned(),
                    },
                )
                .await;
                match task {
                    Ok(t) => {
                        state.events.notify_queue_on_commit(&vm.id.to_string());
                        tracing::info!("queued browser_install {} for vm {}", t.id, vm.id);
                        browser_install_detail = Some(serde_json::json!({
                            "requested": true,
                            "queued": true,
                            "version": version,
                            "task_id": t.id.to_string(),
                        }));
                    }
                    Err(e) => {
                        tracing::warn!("could not queue browser_install for vm {}: {}", vm.id, e);
                        browser_install_detail = Some(serde_json::json!({
                            "requested": true,
                            "queued": false,
                            "reason": "could not queue browser install task",
                        }));
                    }
                }
            }
            Ok(_) => {
                tracing::warn!(
                    "browser install skipped for vm {}: no approved engine version",
                    vm.id
                );
                browser_install_detail = Some(serde_json::json!({
                    "requested": true,
                    "queued": false,
                    "reason": "no approved engine version",
                }));
            }
            Err(e) => {
                tracing::warn!(
                    "browser install skipped for vm {}: settings lookup failed: {}",
                    vm.id,
                    e
                );
                browser_install_detail = Some(serde_json::json!({
                    "requested": true,
                    "queued": false,
                    "reason": "settings lookup failed",
                }));
            }
        }
    }

    // L-4: a worker joining the fleet is a security-relevant event — record it
    // on the tamper-evident audit chain like every other writer (this used to
    // be a tracing-only placeholder, so enrollments never showed up in
    // GET /api/audit).
    let mut new = AuditNew::new(ActorType::System, "enrollment", "worker_enrolled");
    new.vm_id = Some(vm.id);
    let mut detail = serde_json::json!({
        "name": vm.name,
        "arch": vm.arch.as_str(),
        "auto_approved": auto_approved,
        "auto_approve_ignored": auto_approve_ignored,
    });
    if let Some(install) = browser_install_detail {
        detail["browser_install"] = install;
    }
    new.detail = detail;
    new.source_ip = ip;
    // Best-effort: the VM is registered and the one-time worker secret was
    // already generated — failing the request here would strand the worker.
    // The sweeper's audit appends are logged-not-raised for the same reason.
    if let Err(e) = crate::routes::fleet::audit::record(&state.pool, new).await {
        tracing::warn!("enroll audit append failed: {e}");
    }

    // An auto-approved VM is active right away; queue a status + metrics refresh
    // so the dashboard shows live telemetry as soon as the worker starts
    // polling. Best-effort — never fail the enrollment.
    if auto_approved {
        for action in ["status", "metrics"] {
            let new = ActionTaskNew {
                vm_id: vm.id,
                action_name: action.to_owned(),
                params: serde_json::Value::Object(Default::default()),
                timeout_seconds: state.config.default_task_timeout_seconds as i64,
                created_by: "system:auto-approve".to_owned(),
                idempotency_key: None,
            };
            match crate::models::task::create_action_task(&state.pool, new).await {
                Ok(_) => state.events.notify_queue_on_commit(&vm.id.to_string()),
                Err(e) => {
                    tracing::warn!("could not queue {} refresh for vm {}: {}", action, vm.id, e)
                }
            }
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(WorkerEnrollResponse {
            worker_id: vm.id,
            worker_secret,
            state: vm.state.as_str().to_owned(),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::super::router;
    use super::super::testing::*;
    use super::*;
    use crate::config::Config;
    use serde_json::json;
    use tower::ServiceExt;

    // ---- schemas -----------------------------------------------------------

    #[test]
    fn enroll_validation_matches_the_pydantic_validators() {
        let mut req = WorkerEnrollRequest {
            token: "t".into(),
            name: "w".into(),
            hostname: None,
            ip_address: None,
            arch: WorkerArch::Amd64,
            os_info: json!({}),
            worker_version: None,
            install_browser: None,
        };
        assert!(req.validate().is_ok());

        req.name = "x".repeat(256);
        assert!(req.validate().is_err());
        req.name = "w".into();

        req.ip_address = Some("not-an-ip".into());
        assert!(req.validate().is_err());
        req.ip_address = Some("10.0.0.4".into());
        assert!(req.validate().is_ok());
        req.ip_address = Some("::1".into());
        assert!(req.validate().is_ok(), "IPv6 literals are valid");

        req.os_info = json!(1);
        assert!(req.validate().is_err(), "os_info must be a dict");
        req.os_info = json!({"k".repeat(65): "v"});
        assert!(req.validate().is_err(), "keys are capped at 64 chars");
        req.os_info = json!({"os": "x".repeat(257)});
        assert!(
            req.validate().is_err(),
            "string values are capped at 256 chars"
        );
        req.os_info = json!({"nested": ["x".repeat(5000)]});
        assert!(
            req.validate().is_err(),
            "nested os_info must respect a total bound"
        );
        req.os_info = json!({});
        req.worker_version = Some("v".repeat(65));
        assert!(
            req.validate().is_err(),
            "worker_version is capped at 64 chars"
        );
        req.worker_version = None;
        let many: serde_json::Map<String, serde_json::Value> =
            (0..21).map(|i| (format!("k{i}"), json!(1))).collect();
        req.os_info = serde_json::Value::Object(many);
        assert!(req.validate().is_err(), "at most 20 keys");
    }

    // ---- routes (pre-DB paths) --------------------------------------------

    #[tokio::test]
    async fn enroll_refuses_plaintext_when_tls_is_required() {
        let app = router(test_state(true));
        let mut request = json_request(
            "POST",
            "/api/worker/enroll",
            json!({"token": "t", "name": "w", "arch": "amd64"}),
        );
        request.headers_mut().remove("x-forwarded-proto");
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "TLS is required for worker communication"})
        );
    }

    #[tokio::test]
    async fn enroll_rejects_invalid_schema_before_touching_the_db() {
        let app = router(test_state(false));
        let response = app
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                json!({"token": "t", "name": "x".repeat(256), "arch": "amd64"}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn enroll_rejects_oversized_bodies() {
        let app = router(test_state(false));
        let mut request = json_request(
            "POST",
            "/api/worker/enroll",
            json!({"token": "t", "name": "w", "arch": "amd64"}),
        );
        request
            .headers_mut()
            .insert("content-length", "70000".parse().unwrap());
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "request body too large"})
        );
    }

    #[tokio::test]
    async fn enroll_rejects_oversized_chunked_bodies() {
        let app = router(test_state(false));
        let (request, bytes_read) =
            crate::routes::worker::testing::chunked_request("POST", "/api/worker/enroll", 40, 2048);
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "request body too large"})
        );
        assert!(
            bytes_read.load(std::sync::atomic::Ordering::SeqCst) < 40 * 2048,
            "the handler must stop reading once the byte cap is crossed"
        );
    }

    #[tokio::test]
    async fn enroll_rate_limits_per_client_ip() {
        // H-1: the throttle keys on the LAST forwarded hop — the one the
        // trusted proxy appended — never the client-controlled first entry.
        let pool = crate::db::pool_options(1)
            .connect_lazy("postgres://huginn@localhost/huginn_test")
            .unwrap();
        let config = Config {
            require_tls: false,
            trust_forwarded_for: true,
            ..Config::default()
        };
        let state = WorkerState::new(pool, config);
        state.enroll_limiter.allow("172.16.0.2");
        while state.enroll_limiter.allow("172.16.0.2") {}
        let app = router(state);
        let mut request = json_request(
            "POST",
            "/api/worker/enroll",
            json!({"token": "t", "name": "w", "arch": "amd64"}),
        );
        request.headers_mut().insert(
            "x-forwarded-for",
            "198.51.100.9, 172.16.0.2".parse().unwrap(),
        );
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().get("retry-after").is_some());
        assert_eq!(
            body_json(response).await,
            json!({"detail": "rate limit exceeded; slow down"})
        );
    }

    /// L-4: a successful enrollment lands on the tamper-evident audit chain
    /// (skipped unless `HUGINN_TEST_DATABASE_URL` is set).
    #[tokio::test]
    async fn enrollment_is_audited_on_the_hash_chain() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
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

        let config = Config {
            require_tls: false,
            ..Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        // A usable auto-approving enrollment token.
        let plaintext = "join-me";
        crate::models::enrollment::create_token(
            &pool,
            crate::models::enrollment::EnrollmentTokenNew {
                token_hash: state.security.hash_secret(plaintext),
                label: "test".into(),
                created_by: Uuid::new_v4(),
                ttl_seconds: 3600,
                max_uses: 1,
                auto_approve: true,
                install_browser: false,
            },
        )
        .await
        .unwrap();

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                json!({"token": plaintext, "name": "w1", "arch": "amd64"}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = body_json(response).await;
        let vm_id: Uuid = body["worker_id"].as_str().unwrap().parse().unwrap();

        // The chain contains exactly one enrollment entry with the expected
        // shape...
        let entries = crate::models::audit::list_filtered(&pool, None, Some("worker_enrolled"), 10)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1, "one worker_enrolled entry");
        let entry = &entries[0];
        assert_eq!(entry.actor_type, crate::models::ActorType::System);
        assert_eq!(entry.actor_id, "enrollment");
        assert_eq!(entry.vm_id, Some(vm_id));
        assert_eq!(entry.detail["name"], json!("w1"));
        assert_eq!(entry.detail["arch"], json!("amd64"));
        assert_eq!(entry.detail["auto_approved"], json!(true));
        // ...and the whole chain still verifies end to end.
        assert!(
            crate::routes::fleet::audit::verify_chain(&pool)
                .await
                .unwrap(),
            "verify_chain stays true"
        );

        drop(guard);
    }

    /// The enrollment TOKEN's `install_browser` flag is the server-side
    /// policy. A request body asking for the browser engine must not enable
    /// it on a token the admin did not authorize it for — that would let any
    /// enrolling client force the hub to download and install the ~70 MiB
    /// engine on the fleet's network.
    #[tokio::test]
    async fn a_client_cannot_force_the_browser_install_past_the_token_policy() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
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

        let config = Config {
            require_tls: false,
            ..Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        // An auto-approving token that does NOT allow the browser engine.
        let plaintext = "join-me-no-browser";
        crate::models::enrollment::create_token(
            &pool,
            crate::models::enrollment::EnrollmentTokenNew {
                token_hash: state.security.hash_secret(plaintext),
                label: "test".into(),
                created_by: Uuid::new_v4(),
                ttl_seconds: 3600,
                max_uses: 1,
                auto_approve: true,
                install_browser: false,
            },
        )
        .await
        .unwrap();

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                json!({
                    "token": plaintext,
                    "name": "w1",
                    "arch": "amd64",
                    "install_browser": true
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        // The enrollment itself succeeded...
        let (installs,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tasks WHERE type = 'browser_install'::task_type")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            installs, 0,
            "the token policy decides: no browser_install task may be queued"
        );
        // ...and the auto-approve refresh tasks are still there (the
        // enrollment path itself is untouched).
        let (refreshes,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tasks WHERE type = 'action'::task_type")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(refreshes, 2, "status + metrics refresh");

        drop(guard);
    }

    /// Enrollment must not run a release check or change the engine pin: it
    /// uses the approved pin as-is. With no pin, no install task is queued and
    /// the enrollment audit records why.
    #[tokio::test]
    async fn enrollment_uses_existing_pin_and_skips_install_when_unset() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = reset_test_db(&url).await;
        let config = Config {
            require_tls: false,
            ..Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        // Empty pin: no task and an explicit reason in the enrollment audit.
        crate::models::setting::upsert(&pool, crate::models::setting::SettingValues::default())
            .await
            .unwrap();
        let plaintext = "join-empty-pin";
        crate::models::enrollment::create_token(
            &pool,
            crate::models::enrollment::EnrollmentTokenNew {
                token_hash: state.security.hash_secret(plaintext),
                label: "empty-pin".into(),
                created_by: Uuid::new_v4(),
                ttl_seconds: 3600,
                max_uses: 1,
                auto_approve: true,
                install_browser: true,
            },
        )
        .await
        .unwrap();
        let response = app
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                json!({
                    "token": plaintext,
                    "name": "vm-empty-pin",
                    "arch": "amd64",
                    "install_browser": true
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let (installs,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tasks WHERE type = 'browser_install'::task_type")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(installs, 0, "an unset pin must not queue an install");
        let row = crate::models::setting::get_settings_row(&pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.browser_engine_version, "", "the pin stays empty");
        let entries = crate::models::audit::list_filtered(&pool, None, Some("worker_enrolled"), 10)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let detail = entries[0].detail.to_string();
        assert!(
            detail.contains("no approved engine version"),
            "the audit must explain the skipped install: {detail}"
        );

        // Non-empty pin: the task carries that exact pin and the pin is unchanged.
        let pin = crate::models::setting::SettingValues {
            browser_engine_version: "v0.2.4".into(),
            browser_engine_sha256_amd64: "a".repeat(64),
            browser_engine_sha256_arm64: "b".repeat(64),
            ..crate::models::setting::SettingValues::default()
        };
        crate::models::setting::upsert(&pool, pin).await.unwrap();
        let plaintext = "join-pinned";
        crate::models::enrollment::create_token(
            &pool,
            crate::models::enrollment::EnrollmentTokenNew {
                token_hash: state.security.hash_secret(plaintext),
                label: "pinned".into(),
                created_by: Uuid::new_v4(),
                ttl_seconds: 3600,
                max_uses: 1,
                auto_approve: true,
                install_browser: true,
            },
        )
        .await
        .unwrap();
        let response = router(state.clone())
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                json!({
                    "token": plaintext,
                    "name": "vm-pinned",
                    "arch": "amd64",
                    "install_browser": true
                }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let (payload,): (serde_json::Value,) = sqlx::query_as(
            "SELECT payload FROM tasks WHERE type = 'browser_install'::task_type \
             ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(payload["version"], json!("v0.2.4"));
        assert_eq!(payload["sha256"]["amd64"], json!("a".repeat(64)));
        assert_eq!(payload["sha256"]["arm64"], json!("b".repeat(64)));
        let row = crate::models::setting::get_settings_row(&pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.browser_engine_version, "v0.2.4");
        assert_eq!(row.browser_engine_sha256_amd64, "a".repeat(64));
        assert_eq!(row.browser_engine_sha256_arm64, "b".repeat(64));

        drop(guard);
    }

    async fn reset_test_db(url: &str) -> sqlx::PgPool {
        let pool = crate::db::connect(url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");
        pool
    }

    fn enroll_body(token: &str, name: &str) -> serde_json::Value {
        json!({"token": token, "name": name, "arch": "amd64"})
    }

    /// Tokens issued before the limit rule could be auto-approving without a
    /// time limit, a use limit, or either. They must enroll as PENDING and
    /// never queue an install or refresh task.
    #[tokio::test]
    async fn legacy_unlimited_auto_approve_tokens_enroll_as_pending() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = reset_test_db(&url).await;
        let config = Config {
            require_tls: false,
            ..Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);

        let tokens = [
            ("legacy-never-expires", 0, 5_i32),
            ("legacy-unlimited-uses", 3600, 0_i32),
            ("legacy-unlimited-both", 0, 0_i32),
        ];
        for (plaintext, ttl_seconds, max_uses) in tokens {
            crate::models::enrollment::create_token(
                &pool,
                crate::models::enrollment::EnrollmentTokenNew {
                    token_hash: state.security.hash_secret(plaintext),
                    label: plaintext.into(),
                    created_by: Uuid::new_v4(),
                    ttl_seconds,
                    max_uses,
                    auto_approve: true,
                    install_browser: true,
                },
            )
            .await
            .unwrap();
        }

        for (idx, (plaintext, _, _)) in tokens.iter().enumerate() {
            let response = router(state.clone())
                .oneshot(json_request(
                    "POST",
                    "/api/worker/enroll",
                    enroll_body(plaintext, &format!("legacy-vm-{idx}")),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED, "{plaintext}");
            let body = body_json(response).await;
            assert_eq!(
                body["state"],
                json!("pending"),
                "{plaintext}: no auto-approval without both limits"
            );
            let vm_id: Uuid = body["worker_id"].as_str().unwrap().parse().unwrap();
            let vm = crate::models::vm::get_by_id(&pool, vm_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(vm.state, VMState::Pending, "{plaintext}");
            assert!(vm.approved_at.is_none(), "{plaintext}");
        }

        let entries = crate::models::audit::list_filtered(&pool, None, Some("worker_enrolled"), 10)
            .await
            .unwrap();
        assert_eq!(entries.len(), tokens.len());
        for entry in entries {
            assert_eq!(entry.detail["auto_approved"], json!(false));
            assert_eq!(entry.detail["auto_approve_ignored"], json!(true));
        }

        let (tasks,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tasks, 0, "no refresh or browser_install while pending");
        let (stored,): (i64,) = sqlx::query_as("SELECT count(*) FROM enrollment_tokens")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, tokens.len() as i64, "tokens are not deleted");

        drop(guard);
    }

    /// A limited auto-approving token activates VMs until its use cap is
    /// reached, and an expired token is refused.
    #[tokio::test]
    async fn limited_auto_approve_token_stops_after_last_use_and_expiry() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = reset_test_db(&url).await;
        let config = Config {
            require_tls: false,
            ..Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);

        let plaintext = "limited-auto";
        crate::models::enrollment::create_token(
            &pool,
            crate::models::enrollment::EnrollmentTokenNew {
                token_hash: state.security.hash_secret(plaintext),
                label: "limited".into(),
                created_by: Uuid::new_v4(),
                ttl_seconds: 3600,
                max_uses: 2,
                auto_approve: true,
                install_browser: false,
            },
        )
        .await
        .unwrap();

        for name in ["limited-vm-1", "limited-vm-2"] {
            let response = router(state.clone())
                .oneshot(json_request(
                    "POST",
                    "/api/worker/enroll",
                    enroll_body(plaintext, name),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED, "{name}");
            assert_eq!(
                body_json(response).await["state"],
                json!("active"),
                "{name}"
            );
        }

        // The use cap is exhausted: the token is refused.
        let response = router(state.clone())
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                enroll_body(plaintext, "limited-vm-3"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // A limited token that has expired is refused too.
        let expiring = "limited-expiring";
        crate::models::enrollment::create_token(
            &pool,
            crate::models::enrollment::EnrollmentTokenNew {
                token_hash: state.security.hash_secret(expiring),
                label: "expiring".into(),
                created_by: Uuid::new_v4(),
                ttl_seconds: 3600,
                max_uses: 1,
                auto_approve: true,
                install_browser: false,
            },
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE enrollment_tokens SET expires_at = now() - interval '1 second' \
             WHERE token_hash = $1",
        )
        .bind(state.security.hash_secret(expiring))
        .execute(&pool)
        .await
        .unwrap();
        let response = router(state.clone())
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                enroll_body(expiring, "expired-vm"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let entries = crate::models::audit::list_filtered(&pool, None, Some("worker_enrolled"), 10)
            .await
            .unwrap();
        assert_eq!(entries.len(), 2, "only the two successful enrollments");
        for entry in entries {
            assert_eq!(entry.detail["auto_approved"], json!(true));
            assert_eq!(entry.detail["auto_approve_ignored"], json!(false));
        }

        drop(guard);
    }

    /// Auto-approval only activates the VM: it stays in whitelist mode, has no
    /// browsable capability and no tags. Installing the browser remains an
    /// explicit admin choice on the token.
    #[tokio::test]
    async fn auto_approved_worker_stays_unprivileged() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = reset_test_db(&url).await;
        let config = Config {
            require_tls: false,
            ..Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);

        let plaintext = "auto-limited";
        crate::models::enrollment::create_token(
            &pool,
            crate::models::enrollment::EnrollmentTokenNew {
                token_hash: state.security.hash_secret(plaintext),
                label: "auto".into(),
                created_by: Uuid::new_v4(),
                ttl_seconds: 3600,
                max_uses: 1,
                auto_approve: true,
                install_browser: false,
            },
        )
        .await
        .unwrap();

        let response = router(state.clone())
            .oneshot(json_request(
                "POST",
                "/api/worker/enroll",
                enroll_body(plaintext, "auto-vm"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let vm_id: Uuid = body_json(response).await["worker_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();

        let vm = crate::models::vm::get_by_id(&pool, vm_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(vm.state, VMState::Active);
        assert_eq!(vm.exec_mode, crate::models::ExecMode::Whitelist);
        assert!(!vm.browser_enabled);
        assert!(vm.approved_at.is_some());
        let (tag_count,): (i64,) = sqlx::query_as("SELECT count(*) FROM vm_tags WHERE vm_id = $1")
            .bind(vm_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tag_count, 0, "auto-approved worker gets no tag");

        drop(guard);
    }
}
