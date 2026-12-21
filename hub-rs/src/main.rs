//! huginn-hub — the Huginn hub (Rust port of `hub/`).
//!
//! Application assembly, port of `hub/app/main.py`: config validation
//! (fail-closed in prod), database migrations, bootstrap admin, the background
//! sweeper (task timeouts, offline VMs, scheduled commands), and the merged
//! router (worker + auth/MFA/users + fleet/execution/audit/SSE + admin CRUD).

mod config;
mod db;
mod error;
mod models;
mod routes;
mod security;
mod services;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{routing::get, Json, Router};
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use config::Config;
use models::audit::AuditNew;
use models::enums::{ActorType, TaskType, UserRole, VMState};
use models::task::SweepConfig;
use models::vm::VmListFilter;
use routes::admin::{schedules as admin_schedules, AdminState};
use routes::authapi::AuthState;
use routes::fleet::{events::EventBus, FleetState};
use routes::metrics::{MetricsLayer, MetricsState};
use routes::worker::WorkerState;
use services::metrics::Metrics;
use services::task_events::TaskEvents;

/// Safe host/database label for the CLI: never echoes credentials or the full
/// URL, even when the URL is malformed.
fn format_database_target(url: &str) -> String {
    fn safe_part(value: &str, allow_slash: bool) -> String {
        let valid = value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '-' | ':')
                || (allow_slash && c == '/')
        });
        if valid {
            value.to_owned()
        } else {
            "?".to_owned()
        }
    }

    let Ok(opts) = url.parse::<sqlx::postgres::PgConnectOptions>() else {
        return "host=? db=?".to_owned();
    };
    let host = match opts.get_socket() {
        Some(socket) => safe_part(&socket.to_string_lossy(), true),
        None => safe_part(opts.get_host(), false),
    };
    let db = match opts.get_database() {
        Some(db) if !db.is_empty() => safe_part(db, false),
        _ => match opts.get_username() {
            "" => "default".to_owned(),
            username => safe_part(username, false),
        },
    };
    format!("host={host} db={db}")
}

/// `audit check-anchors <file>`: read-only verification against PostgreSQL.
async fn run_check_anchors(file: &str) -> i32 {
    let text = match services::audit_anchor::read_anchor_source(file) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("huginn-hub: cannot read {file}: {e}");
            return 2;
        }
    };
    let parsed = services::audit_anchor::parse_anchor_lines(&text);
    if parsed.entries.is_empty() {
        eprintln!("huginn-hub: no audit anchors found in {file}");
        return 2;
    }
    if parsed.malformed > 0 {
        println!("malformed anchors: {}", parsed.malformed);
    }
    let env = match config::read_huginn_env(std::env::vars_os()) {
        Ok(env) => env,
        Err(e) => {
            eprintln!("huginn-hub: {e}");
            return 2;
        }
    };
    let url = config::resolve_database_url(&env);
    eprintln!(
        "huginn-hub: checking database {}",
        format_database_target(&url)
    );
    let pool = match db::connect(&url, 2).await {
        Ok(pool) => pool,
        Err(e) => {
            eprintln!("huginn-hub: database connection failed: {e}");
            return 2;
        }
    };
    let outcome = match services::audit_anchor::check_anchors_text(&pool, &text).await {
        Ok(outcome) => outcome,
        Err(e) => {
            eprintln!("huginn-hub: {e}");
            return 2;
        }
    };
    match outcome {
        services::audit_anchor::CheckAnchorsOutcome::NoAnchors => {
            eprintln!("huginn-hub: no audit anchors found in {file}");
            2
        }
        services::audit_anchor::CheckAnchorsOutcome::Report(report) => {
            println!(
                "anchors: {} checked, {} malformed",
                report.anchors, report.malformed
            );
            if let Some(bad) = &report.first_bad {
                println!("{bad}");
            }
            if let Some(chain) = &report.chain_error {
                println!("{chain}");
            }
            let code = report.exit_code();
            if code == 0 {
                println!(
                    "ok: {} anchors match and the audit chain is intact",
                    report.anchors
                );
            }
            code
        }
    }
}

/// `GET /healthz` (meta endpoint of the Python hub).
async fn healthz() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [cmd, sub, file] if cmd == "audit" && sub == "check-anchors" => {
            let code = run_check_anchors(file).await;
            std::process::exit(code);
        }
        _ => {
            eprintln!("usage: huginn-hub [audit check-anchors <file|->]");
            std::process::exit(2);
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = match Config::from_env() {
        Ok(config) => config,
        Err(e) => {
            eprintln!("huginn-hub: {e}");
            std::process::exit(1);
        }
    };
    if std::env::var_os("HUGINN_RATE_LIMIT_EXEC_PER_MINUTE").is_some() {
        tracing::warn!(
            "HUGINN_RATE_LIMIT_EXEC_PER_MINUTE is no longer used; \
             set HUGINN_RATE_LIMIT_GLOBAL_PER_MINUTE and use MCP token rate profiles"
        );
    }
    if std::env::var_os("HUGINN_DB_MAX_OVERFLOW").is_some() {
        tracing::warn!("HUGINN_DB_MAX_OVERFLOW is ignored; the hub uses a fixed database pool");
    }
    if let Err(e) = config.validate_for_prod() {
        eprintln!("huginn-hub: {e}");
        std::process::exit(1);
    }

    let pool = match db::connect(&config.database_url, config.db_pool_size).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("huginn-hub: database connection failed: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = db::run_migrations(&pool).await {
        eprintln!("huginn-hub: migrations failed: {e}");
        std::process::exit(1);
    }

    tokio::spawn(services::audit_anchor::run_anchor_loop(
        pool.clone(),
        services::audit_anchor::write_stdout_line,
        Utc::now,
        services::audit_anchor::AnchorTiming::default(),
    ));

    bootstrap_admin(&pool, &config).await;
    ensure_settings(&pool, &config).await;

    // First start with retention: log the rows affected and wait 24 hours
    // before the first cleanup deletes anything.
    if let Err(e) = services::retention::init_first_start(
        &pool,
        services::retention::RetentionConfig::from_config(&config),
    )
    .await
    {
        tracing::warn!("task retention first-start check failed: {e}");
    }

    // Best-effort: if the browser engine version is unset, record a proposal
    // from the latest Obscura release. The pin is never changed automatically.
    if let Ok(Some(settings)) = models::setting::get_settings_row(&pool).await {
        if settings.browser_engine_version.is_empty() {
            match services::browser_engine::check_for_update(&pool).await {
                Ok(msg) => tracing::info!("browser engine startup check: {msg}"),
                Err(e) => {
                    tracing::warn!("browser engine startup check failed (will retry later): {e}")
                }
            }
        }
    }

    // One event bus shared by the worker long-poll and the fleet routes: a
    // task created on either side wakes the right worker instantly.
    // `TaskEvents::new()` already hands out a shared handle.
    let events = TaskEvents::new();
    // One SSE bus shared by worker results and the sweeper.
    let bus = Arc::new(EventBus::new_default());
    // One shutdown signal shared by SSE streams and long-polls.
    let shutdown = services::shutdown::Shutdown::new();

    let mut worker_state =
        WorkerState::with_events(pool.clone(), config.clone(), events.clone(), bus.clone());
    worker_state.shutdown = shutdown.clone();
    let auth_state = AuthState::new(pool.clone(), config.clone());
    let mut fleet_state =
        FleetState::with_events(pool.clone(), config.clone(), events.clone(), bus.clone());
    fleet_state.shutdown = shutdown.clone();
    let admin_state = AdminState::new(pool.clone(), config.clone());

    // Prometheus metrics: one registry, exposed at GET /metrics, fed by the
    // tower layer below plus live gauges (pool, long-polls, active workers).
    let metrics = Arc::new(Metrics::new());
    let metrics_state = MetricsState::new(metrics.clone())
        .with_pool(pool.clone())
        .with_events(events.clone())
        .workers_window(config.heartbeat_offline_seconds);

    tokio::spawn(sweeper(
        pool.clone(),
        config.clone(),
        events.clone(),
        bus.clone(),
    ));

    let app: Router = routes::worker::router(worker_state)
        .merge(routes::authapi::router(auth_state))
        .merge(routes::fleet::router(fleet_state))
        .merge(routes::admin::router(admin_state))
        .merge(routes::metrics::router(metrics_state))
        .route("/healthz", get(healthz))
        .layer(MetricsLayer::new(metrics.clone()));

    let port: u16 = std::env::var("HUGINN_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8000);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    tracing::info!("huginn-hub listening on {addr}");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    let shutdown_for_signal = shutdown.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_for_signal.trigger();
        tokio::time::sleep(Duration::from_secs(8)).await;
        tracing::error!("graceful shutdown timed out after 8s; forcing exit");
        eprintln!("huginn-hub: graceful shutdown timed out after 8s, forcing exit");
        std::process::exit(0);
    });
    let shutdown_for_server = shutdown.clone();
    // `into_make_service_with_connect_info` feeds `ConnectInfo<SocketAddr>` to
    // the extractors — without it every `client_ip` (audit source_ip) is None.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    // Graceful shutdown: on SIGTERM/SIGINT stop accepting, let in-flight
    // requests finish (SSE streams close and long-polls return null through
    // the shared shutdown signal), then exit. The 8 s bound above below the
    // default 10 s container stop timeout forces the exit if a request hangs.
    .with_graceful_shutdown(async move {
        shutdown_for_server.wait().await;
    })
    .await
    .expect("serve");
}

/// Resolves on SIGTERM or SIGINT (systemd stop / docker stop / Ctrl-C).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("shutdown signal received — draining connections");
}

/// Port of `users_service.ensure_bootstrap_admin` (called from `lifespan`):
/// create the first admin from the environment only on an empty user table.
async fn bootstrap_admin(pool: &sqlx::PgPool, config: &Config) {
    // Count every admin row, including deactivated ones, so a restart never
    // creates another auto-bootstrapped admin once the first one existed.
    let admins = models::user::count_all_admins(pool).await.unwrap_or(0);
    if admins > 0 {
        return;
    }
    let Some(password) = config.bootstrap_admin_password.as_ref() else {
        return;
    };
    if password.is_empty() {
        return;
    }
    let password_hash = match security::password::hash_password_async(password).await {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("bootstrap admin: cannot hash password: {e}");
            return;
        }
    };
    let mut new = models::user::UserNew::new(config.bootstrap_admin_username.clone());
    new.password_hash = Some(password_hash);
    new.role = UserRole::Admin;
    new.is_active = true;
    match models::user::create(pool, new).await {
        Ok(admin) => tracing::info!("bootstrapped initial admin user {:?}", admin.username),
        Err(e) => tracing::error!("bootstrap admin failed: {e}"),
    }
}

/// Port of `settings_service.ensure_settings` (called from `lifespan`): seed
/// the single-row settings table from the environment on first boot.
async fn ensure_settings(pool: &sqlx::PgPool, config: &Config) {
    if models::setting::get_settings_row(pool)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return;
    }
    // Every field `settings_service.ensure_settings` seeds from app settings.
    let values = models::setting::SettingValues {
        target_worker_version: config.target_worker_version.clone(),
        target_release_repo: config.target_release_repo.clone(),
        allowed_release_domains: json!(config.allowed_release_domains()),
        require_admin_mfa: config.require_admin_mfa,
        allow_password_login: config.allow_password_login,
        webauthn_rp_id: config.webauthn_rp_id.clone(),
        webauthn_rp_name: config.webauthn_rp_name.clone(),
        webauthn_origin: config.webauthn_origin.clone(),
        oidc_enabled: config.oidc_enabled,
        oidc_provider_name: config.oidc_provider_name.clone(),
        oidc_issuer: config.oidc_issuer.clone(),
        oidc_client_id: config.oidc_client_id.clone(),
        // Python: `oidc_client_secret or None`
        oidc_client_secret: (!config.oidc_client_secret.is_empty())
            .then(|| config.oidc_client_secret.clone()),
        oidc_redirect_url: config.oidc_redirect_url.clone(),
        oidc_post_login_redirect: config.oidc_post_login_redirect.clone(),
        ..Default::default()
    };
    match models::setting::upsert(pool, values).await {
        Ok(_) => tracing::info!("seeded settings row"),
        Err(e) => tracing::error!("ensure_settings failed: {e}"),
    }
}

/// Log the panic payload without hiding it, then let the sweeper continue.
fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Run one sweeper step in its own task so a panic is logged and contained.
async fn run_sweeper_step<F>(name: &'static str, fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    match tokio::spawn(fut).await {
        Ok(()) => {}
        Err(e) if e.is_panic() => {
            let msg = panic_message(e.into_panic());
            tracing::error!("sweeper step {name} panicked: {msg}");
        }
        Err(e) => tracing::error!("sweeper step {name} failed: {e}"),
    }
}

/// Background sweeper (port of `app/services/background.py`): task timeouts,
/// offline VMs, and due scheduled commands. Runs every 30 s.
async fn sweeper(pool: sqlx::PgPool, config: Config, events: Arc<TaskEvents>, bus: Arc<EventBus>) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;

        // 1. Timed-out dispatched tasks: idempotent actions are re-queued
        // (retry budget left) or dead-lettered; any other lost task fails.
        {
            let pool = pool.clone();
            let config = config.clone();
            let events = events.clone();
            let bus = bus.clone();
            run_sweeper_step("sweep_timeouts", async move {
                let sweep_cfg = SweepConfig {
                    grace_seconds: config.default_task_timeout_seconds as i64 * 2 + 30,
                    dead_letter_retries: config.task_dead_letter_retries,
                };
                match models::task::sweep_timeouts(&pool, sweep_cfg).await {
                    Ok(res) => {
                        for vm_id in &res.requeued_vm_ids {
                            events.notify_queue(&vm_id.to_string());
                        }
                        for id in res.dead_lettered.iter().chain(res.failed.iter()) {
                            events.notify(&id.to_string());
                        }
                        if !res.requeued_vm_ids.is_empty()
                            || !res.dead_lettered.is_empty()
                            || !res.failed.is_empty()
                        {
                            bus.publish_hint("tasks");
                        }
                    }
                    Err(e) => tracing::warn!("sweep_timeouts failed: {e}"),
                }
            })
            .await;
        }

        // 1b. Pending tasks older than HUGINN_PENDING_TASK_MAX_AGE_HOURS
        // are cancelled with an audit entry (0 disables the expiry).
        match models::task::sweep_pending_tasks(&pool, config.pending_task_max_age_hours).await {
            Ok(expired) => {
                for task in &expired {
                    events.notify(&task.id.to_string());
                }
                if !expired.is_empty() {
                    bus.publish_hint("tasks");
                }
            }
            Err(e) => tracing::warn!("sweep_pending_tasks failed: {e}"),
        }

        // 2. Active VMs without a fresh heartbeat → offline (+ dashboard hint).
        {
            let pool = pool.clone();
            let config = config.clone();
            let bus = bus.clone();
            run_sweeper_step("sweep_offline_vms", async move {
                match models::vm::sweep_offline_vms(&pool, config.heartbeat_offline_seconds as i64)
                    .await
                {
                    Ok(vms) => {
                        if !vms.is_empty() {
                            bus.publish_hint("vms");
                        }
                    }
                    Err(e) => tracing::warn!("sweep_offline_vms failed: {e}"),
                }
            })
            .await;
        }

        // 3. Due scheduled commands.
        {
            let pool = pool.clone();
            let config = config.clone();
            let events = events.clone();
            let bus = bus.clone();
            run_sweeper_step("run_due_schedules", async move {
                run_due_schedules(&pool, &config, &events, &bus).await;
            })
            .await;
        }

        // 4. Daily S3 backup + retention (best-effort: never breaks the loop).
        {
            let pool = pool.clone();
            run_sweeper_step("sweep_backup", async move {
                let report = crate::services::backup::sweep_backup(&pool).await;
                if let Some(reason) = report.skipped {
                    tracing::debug!("backup sweep skipped: {reason}");
                }
            })
            .await;
        }

        // 5. Browser engine (Obscura) update check — best-effort, never breaks
        //    the loop. Records a proposal only; an admin approves it. Runs
        //    only when enabled, at the configured UTC time, at most daily.
        {
            let pool = pool.clone();
            run_sweeper_step("browser_engine_check", async move {
                if let Ok(Some(settings)) = crate::models::setting::get_settings_row(&pool).await {
                    let now = chrono::Utc::now();
                    if crate::services::browser_engine::should_check_now(
                        settings.browser_engine_auto_update,
                        &settings.browser_engine_check_time,
                        settings.browser_engine_last_check_at,
                        now,
                    ) {
                        match crate::services::browser_engine::check_for_update(&pool).await {
                            Ok(msg) => tracing::info!("browser engine check: {msg}"),
                            Err(e) => tracing::warn!("browser engine check failed: {e}"),
                        }
                    }
                }
            })
            .await;
        }

        // 6. Task output and row retention (hourly, after the 24 h delay).
        {
            let pool = pool.clone();
            let config = config.clone();
            run_sweeper_step("task_retention", async move {
                let retention_cfg = services::retention::RetentionConfig::from_config(&config);
                if let Err(e) =
                    services::retention::sweep_task_retention(&pool, retention_cfg).await
                {
                    tracing::warn!("task retention cleanup failed: {e}");
                }
            })
            .await;
        }
    }
}

/// Port of `scheduled_commands.run_due`: create tasks for every enabled
/// schedule whose cron time has passed. The due run is claimed atomically
/// inside the task/audit transaction; each VM has its own savepoint.
async fn run_due_schedules(
    pool: &sqlx::PgPool,
    config: &Config,
    events: &TaskEvents,
    bus: &EventBus,
) {
    let now = Utc::now();
    let schedules = match models::scheduled_command::list_enabled(pool).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("list_enabled schedules failed: {e}");
            return;
        }
    };
    for sched in schedules {
        run_due_schedule(pool, config, events, bus, &sched, now).await;
    }
}

async fn run_due_schedule(
    pool: &sqlx::PgPool,
    config: &Config,
    events: &TaskEvents,
    bus: &EventBus,
    sched: &models::scheduled_command::ScheduledCommand,
    now: chrono::DateTime<Utc>,
) {
    let Some(next) = admin_schedules::next_run_at(sched, None) else {
        return;
    };
    if next > now {
        return;
    }
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!("schedule {} begin failed: {e}", sched.name);
            return;
        }
    };
    let claimed: Result<Option<(Uuid,)>, sqlx::Error> = sqlx::query_as(
        "UPDATE scheduled_commands SET last_run_at = $2, updated_at = $2 \
         WHERE id = $1 AND last_run_at IS NOT DISTINCT FROM $3 AND enabled \
           AND updated_at = $4 \
         RETURNING id",
    )
    .bind(sched.id)
    .bind(now)
    .bind(sched.last_run_at)
    .bind(sched.updated_at)
    .fetch_optional(&mut *tx)
    .await;
    match claimed {
        Ok(Some(_)) => {}
        Ok(None) => {
            let _ = tx.rollback().await;
            return;
        }
        Err(e) => {
            tracing::warn!("schedule {} claim failed: {e}", sched.name);
            let _ = tx.rollback().await;
            return;
        }
    }

    let targets = resolve_schedule_targets(pool, sched).await;
    let mut appended_audits: Vec<String> = Vec::new();

    if sched.target_kind == "all_active" {
        let skipped: Result<i64, sqlx::Error> =
            sqlx::query_scalar("SELECT count(*) FROM vms WHERE state = $1")
                .bind(VMState::Offline)
                .fetch_one(&mut *tx)
                .await;
        match skipped {
            Ok(count) if count > 0 => {
                tracing::warn!(
                    "schedule {} skipped {} offline VM(s) for all_active target",
                    sched.name,
                    count
                );
                let audit = AuditNew {
                    actor_type: ActorType::System,
                    actor_id: sched.name.clone(),
                    event_type: "schedule_skipped".into(),
                    vm_id: None,
                    action_name: sched.action_name.clone(),
                    command: sched.command.clone(),
                    result_status: None,
                    exit_code: None,
                    detail: json!({
                        "schedule_id": sched.id.to_string(),
                        "skipped_offline_vms": count
                    }),
                    source_ip: None,
                };
                match sqlx::query("SAVEPOINT schedule_skipped")
                    .execute(&mut *tx)
                    .await
                {
                    Ok(_) => match models::audit::append_chained_on(&mut tx, audit).await {
                        Ok(row) => {
                            let _ = sqlx::query("RELEASE SAVEPOINT schedule_skipped")
                                .execute(&mut *tx)
                                .await;
                            appended_audits.push(row.event_type);
                        }
                        Err(e) => {
                            tracing::warn!("schedule {} skipped audit failed: {e}", sched.name);
                            let _ = sqlx::query("ROLLBACK TO SAVEPOINT schedule_skipped")
                                .execute(&mut *tx)
                                .await;
                            let _ = sqlx::query("RELEASE SAVEPOINT schedule_skipped")
                                .execute(&mut *tx)
                                .await;
                        }
                    },
                    Err(e) => {
                        tracing::warn!(
                            "schedule {} skipped audit savepoint failed: {e}",
                            sched.name
                        );
                    }
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("schedule {} offline VM count failed: {e}", sched.name),
        }
    }

    let created_by = format!("schedule:{}", sched.id);
    let mut committed_vms: Vec<Uuid> = Vec::new();
    let mut abort_tx = false;
    for vm in targets {
        // M-4: the scheduler must not bypass the exec-mode gate the API
        // enforces (routes/fleet/tasks/create.rs) — skip this VM.
        if !schedule_allowed_on(sched, &vm) {
            tracing::warn!(
                "schedule {} skipped for VM {}: exec mode {:?} forbids {}",
                sched.name,
                vm.id,
                vm.exec_mode,
                sched.task_kind
            );
            continue;
        }
        let Some(task) = prepare_scheduled_task(pool, config, sched, &vm).await else {
            continue;
        };
        if let Err(e) = sqlx::query("SAVEPOINT schedule_vm").execute(&mut *tx).await {
            tracing::warn!(
                "schedule {} savepoint failed for VM {}: {e}",
                sched.name,
                vm.id
            );
            abort_tx = true;
            break;
        }
        let result: Result<String, crate::db::DbError> = async {
            let task_id = insert_scheduled_task_in_tx(&mut tx, vm.id, &created_by, &task).await?;
            // Record the trigger in the audit log (actor = schedule name, the
            // id lives in detail), exactly like the Python service.
            let audit = AuditNew {
                actor_type: ActorType::System,
                actor_id: sched.name.clone(),
                event_type: if sched.task_kind == "action" {
                    "scheduled_action".into()
                } else {
                    "scheduled_command".into()
                },
                vm_id: Some(vm.id),
                action_name: sched.action_name.clone(),
                command: sched.command.clone(),
                result_status: None,
                exit_code: None,
                detail: json!({
                    "schedule_id": sched.id.to_string(),
                    "task_id": task_id.to_string()
                }),
                source_ip: None,
            };
            let row = models::audit::append_chained_on(&mut tx, audit).await?;
            Ok(row.event_type)
        }
        .await;
        match result {
            Ok(event_type) => {
                if let Err(e) = sqlx::query("RELEASE SAVEPOINT schedule_vm")
                    .execute(&mut *tx)
                    .await
                {
                    tracing::warn!(
                        "schedule {} release savepoint failed for VM {}: {e}",
                        sched.name,
                        vm.id
                    );
                    abort_tx = true;
                    break;
                }
                committed_vms.push(vm.id);
                appended_audits.push(event_type);
            }
            Err(e) => {
                tracing::warn!("schedule {} failed for VM {}: {e}", sched.name, vm.id);
                let rolled_back = sqlx::query("ROLLBACK TO SAVEPOINT schedule_vm")
                    .execute(&mut *tx)
                    .await;
                if let Err(re) = rolled_back {
                    tracing::warn!(
                        "schedule {} rollback failed for VM {}: {re}",
                        sched.name,
                        vm.id
                    );
                    abort_tx = true;
                    break;
                }
                let _ = sqlx::query("RELEASE SAVEPOINT schedule_vm")
                    .execute(&mut *tx)
                    .await;
            }
        }
    }
    if abort_tx {
        let _ = tx.rollback().await;
        return;
    }
    match tx.commit().await {
        Ok(()) => {
            for event_type in &appended_audits {
                crate::services::audit_anchor::notify_if_sensitive(event_type);
            }
            if !committed_vms.is_empty() {
                for vm_id in committed_vms {
                    events.notify_queue(&vm_id.to_string());
                }
                bus.publish_hint("tasks");
            }
        }
        Err(e) => tracing::warn!("schedule {} commit failed: {e}", sched.name),
    }
}

struct PreparedScheduledTask {
    task_type: TaskType,
    action_name: Option<String>,
    payload: serde_json::Value,
}

/// Build the task for one target VM of a due schedule. Returns `None` (after a
/// warning) when a custom action is missing/disabled or not allowed on the VM.
async fn prepare_scheduled_task(
    pool: &sqlx::PgPool,
    config: &Config,
    sched: &models::scheduled_command::ScheduledCommand,
    vm: &models::vm::VM,
) -> Option<PreparedScheduledTask> {
    let timeout_seconds = config.default_task_timeout_seconds as i64;
    if sched.task_kind == "action" {
        let action_name = sched.action_name.clone().unwrap_or_default();
        if routes::fleet::tasks::action_spec(&action_name).is_some() {
            Some(PreparedScheduledTask {
                task_type: TaskType::Action,
                action_name: Some(action_name.clone()),
                payload: json!({
                    "action": action_name,
                    "params": sched.params.clone(),
                    "timeout": timeout_seconds
                }),
            })
        } else {
            let action = match models::custom_action::get_by_name(pool, &action_name).await {
                Ok(Some(action)) if action.enabled => action,
                Ok(Some(_)) => {
                    tracing::warn!(
                        "schedule {} skipped for VM {}: custom action {} is disabled",
                        sched.name,
                        vm.id,
                        action_name
                    );
                    return None;
                }
                Ok(None) => {
                    tracing::warn!(
                        "schedule {} skipped for VM {}: custom action {} not found",
                        sched.name,
                        vm.id,
                        action_name
                    );
                    return None;
                }
                Err(e) => {
                    tracing::warn!(
                        "schedule {} skipped for VM {}: custom action lookup failed: {e}",
                        sched.name,
                        vm.id
                    );
                    return None;
                }
            };
            match models::custom_action::vm_allowed(pool, action.id, vm.id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        "schedule {} skipped for VM {}: custom action {} tags not allowed",
                        sched.name,
                        vm.id,
                        action_name
                    );
                    return None;
                }
                Err(e) => {
                    tracing::warn!(
                        "schedule {} skipped for VM {}: custom action tag check failed: {e}",
                        sched.name,
                        vm.id
                    );
                    return None;
                }
            }
            let payload = models::task::custom_action_payload(
                &action.name,
                &action.commands,
                timeout_seconds,
            );
            Some(PreparedScheduledTask {
                task_type: TaskType::Action,
                action_name: Some(action.name),
                payload,
            })
        }
    } else {
        Some(PreparedScheduledTask {
            task_type: TaskType::Command,
            action_name: None,
            payload: json!({
                "command": sched.command.clone().unwrap_or_default(),
                "timeout": timeout_seconds
            }),
        })
    }
}

/// Insert a scheduled task inside the scheduler's transaction/savepoint.
async fn insert_scheduled_task_in_tx(
    conn: &mut sqlx::PgConnection,
    vm_id: Uuid,
    created_by: &str,
    task: &PreparedScheduledTask,
) -> Result<Uuid, crate::db::DbError> {
    let vm_state: Option<(VMState,)> =
        sqlx::query_as("SELECT state FROM vms WHERE id = $1 FOR SHARE")
            .bind(vm_id)
            .fetch_optional(&mut *conn)
            .await?;
    if matches!(vm_state, Some((VMState::Revoked,))) {
        return Err(crate::db::DbError::VmRevoked);
    }
    let id = Uuid::new_v4();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO tasks (id, vm_id, type, action_name, payload, status, stdout, stderr, \
         exit_code, error, retries, created_by, idempotency_key, dispatched_at, started_at, \
         finished_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 'pending'::task_status, NULL, NULL, NULL, NULL, 0, \
         $6, NULL, NULL, NULL, NULL, $7, $7)",
    )
    .bind(id)
    .bind(vm_id)
    .bind(task.task_type)
    .bind(&task.action_name)
    .bind(&task.payload)
    .bind(created_by)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(id)
}

/// M-4: whether a due schedule may create its task on `vm` — the scheduler
/// must not bypass the exec-mode gate the API enforces
/// (`routes/fleet/tasks/create.rs`):
///
/// * a free command requires `unrestricted` mode (`create_command_task`);
/// * an action outside the built-in catalog is an admin-defined custom
///   command, which requires `custom` or `unrestricted`
///   (`create_custom_action_task`);
/// * built-in actions keep going through the normal action validation.
fn schedule_allowed_on(
    sched: &models::scheduled_command::ScheduledCommand,
    vm: &models::vm::VM,
) -> bool {
    if sched.task_kind == "action" {
        let name = sched.action_name.as_deref().unwrap_or_default();
        if routes::fleet::tasks::action_spec(name).is_some() {
            return true; // built-in action: normal validation applies
        }
        return matches!(
            vm.exec_mode,
            models::enums::ExecMode::Custom | models::enums::ExecMode::Unrestricted
        );
    }
    vm.exec_mode == models::enums::ExecMode::Unrestricted
}

/// Active VMs a schedule targets (port of `_resolve_targets`).
async fn resolve_schedule_targets(
    pool: &sqlx::PgPool,
    sched: &models::scheduled_command::ScheduledCommand,
) -> Vec<models::vm::VM> {
    match sched.target_kind.as_str() {
        "vm" => {
            let Some(vm_id) = sched.target_vm_id else {
                return Vec::new();
            };
            match models::vm::get_by_id(pool, vm_id).await {
                Ok(Some(vm)) if matches!(vm.state, VMState::Active | VMState::Offline) => {
                    vec![vm]
                }
                _ => Vec::new(),
            }
        }
        "tag" => {
            let Some(tag_id) = sched.target_tag_id else {
                return Vec::new();
            };
            let vm_ids = models::tag::vm_ids_for_tags(pool, &[tag_id])
                .await
                .unwrap_or_default();
            let mut targets = models::vm::list_vms(
                pool,
                VmListFilter {
                    state: None,
                    allowed_vm_ids: Some(vm_ids),
                    tag_ids: None,
                },
            )
            .await
            .unwrap_or_default();
            targets.retain(|vm| matches!(vm.state, VMState::Active | VMState::Offline));
            targets
        }
        "all_active" => models::vm::list_vms(
            pool,
            VmListFilter {
                state: Some(VMState::Active),
                allowed_vm_ids: None,
                tag_ids: None,
            },
        )
        .await
        .unwrap_or_default(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use models::enums::{ExecMode, VMState, WorkerArch};
    use models::scheduled_command::ScheduledCommand;
    use uuid::Uuid;

    #[test]
    fn database_target_display_shows_host_and_db_without_password() {
        let shown = format_database_target("postgresql://huginn:s3cret@db.internal:5432/huginn");
        assert_eq!(shown, "host=db.internal db=huginn");
        let default_url = config::Config::default().database_url;
        assert_eq!(
            format_database_target(&default_url),
            "host=localhost db=huginn"
        );

        for url in [
            "postgresql://huginn:s3cret@db.internal:5432/huginn",
            "postgres://u:p%40ss@db/h",
            "postgresql://user:s3cret@db:notaport/huginn",
            "postgresql://user:s3cret@",
            "postgresql://user:s3cret@host",
            "not a url with s3cret",
            "mysql://user:s3cret@host/db",
        ] {
            let shown = format_database_target(url);
            assert!(!shown.contains("s3cret"), "{url} -> {shown}");
            assert!(!shown.contains("p%40ss"), "{url} -> {shown}");
            assert!(
                !shown.contains("://"),
                "must not print the full URL: {url} -> {shown}"
            );
        }
    }

    #[test]
    fn database_target_display_uses_sqlx_url_parsing() {
        assert_eq!(
            format_database_target("postgresql://db/huginn?password=pa@ss"),
            "host=db db=huginn"
        );
        assert_eq!(
            format_database_target(
                "postgresql://db/huginn?user=ops@corp.example.com&password=pa@ss"
            ),
            "host=db db=huginn"
        );
        assert_eq!(
            format_database_target("postgresql://huginn:p%40ss@db/huginn"),
            "host=db db=huginn"
        );
        assert_eq!(
            format_database_target("postgresql://huginn:pa/ss@db/huginn"),
            "host=? db=?"
        );
        assert_eq!(
            format_database_target("postgresql://huginn:pa@ss@db:notaport/huginn"),
            "host=? db=?"
        );
        assert_eq!(
            format_database_target("not a url with pa@ss"),
            "host=? db=?"
        );

        for url in [
            "postgresql://db/huginn?password=pa@ss",
            "postgresql://db/huginn?user=ops@corp.example.com&password=pa@ss",
            "postgresql://huginn:p%40ss@db/huginn",
            "postgresql://huginn:pa/ss@db/huginn",
            "postgresql://huginn:pa@ss@db:notaport/huginn",
            "not a url with pa@ss",
        ] {
            let shown = format_database_target(url);
            for secret in ["pa@ss", "pa", "ss", "p%40ss", "p@ss"] {
                assert!(
                    !shown.contains(secret),
                    "password fragment {secret:?} leaked: {url} -> {shown}"
                );
            }
            assert!(
                !shown.contains("://"),
                "must not print the full URL: {url} -> {shown}"
            );
        }

        assert_eq!(
            format_database_target("postgresql://huginn:s3cret@ignored/db?host=real.db"),
            "host=real.db db=db"
        );
        assert_eq!(
            format_database_target("postgresql://huginn:s3cret@ignored/huginn?dbname=otherdb"),
            "host=ignored db=otherdb"
        );
        assert_eq!(
            format_database_target(
                "postgresql://huginn:s3cret@ignored/huginn?host=/var/run/postgresql"
            ),
            "host=/var/run/postgresql db=huginn"
        );
        assert_eq!(
            format_database_target("postgresql://huginn:s3cret@db"),
            "host=db db=huginn"
        );
    }

    #[test]
    fn database_target_display_sanitizes_unexpected_characters() {
        let shown = format_database_target("postgresql://huginn:123/ss@db/huginn");
        assert_eq!(shown, "host=huginn db=?");
        assert!(!shown.contains("ss"), "{shown}");
        assert!(!shown.contains("123"), "{shown}");

        assert_eq!(
            format_database_target("postgresql://db?user=ops@corp.example.com"),
            "host=db db=?"
        );
        assert_eq!(
            format_database_target("postgresql://huginn:s3cret@db/hug%0Ainn"),
            "host=db db=?"
        );
    }

    fn vm_with(mode: ExecMode) -> models::vm::VM {
        models::vm::VM {
            id: Uuid::new_v4(),
            name: "worker-1".into(),
            hostname: None,
            ip_address: None,
            arch: WorkerArch::Amd64,
            os_info: json!({}),
            state: VMState::Active,
            exec_mode: mode,
            max_exec_mode: None,
            worker_version: None,
            worker_secret_hash: None,
            enrollment_token_id: None,
            approved_by: None,
            last_heartbeat_at: None,
            enrolled_at: None,
            approved_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            browser_enabled: false,
            browser_engine_version: None,
            browser_engine_reported_at: None,
        }
    }

    fn schedule(task_kind: &str, action: Option<&str>) -> ScheduledCommand {
        ScheduledCommand {
            id: Uuid::new_v4(),
            name: "nightly".into(),
            enabled: true,
            target_kind: "vm".into(),
            target_vm_id: Some(Uuid::new_v4()),
            target_tag_id: None,
            task_kind: task_kind.into(),
            action_name: action.map(str::to_owned),
            params: json!({}),
            command: Some("ls".into()),
            cron_expression: "0 3 * * *".into(),
            last_run_at: None,
            run_base_at: None,
            created_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn b4_sweeper_survives_a_panicking_step() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let ran_next = std::sync::Arc::new(AtomicBool::new(false));
        let flag = ran_next.clone();
        run_sweeper_step("panicking", async {
            panic!("simulated sweeper panic");
        })
        .await;
        run_sweeper_step("following", async move {
            flag.store(true, Ordering::SeqCst);
        })
        .await;
        assert!(
            ran_next.load(Ordering::SeqCst),
            "the sweeper must run the next step after a panic"
        );
    }

    async fn make_schedule_due(pool: &sqlx::PgPool, schedule_id: Uuid, old: chrono::DateTime<Utc>) {
        sqlx::query(
            "UPDATE scheduled_commands SET created_at = $2, updated_at = $2, last_run_at = $2 \
             WHERE id = $1",
        )
        .bind(schedule_id)
        .bind(old)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tag_schedule_targets_only_active_and_offline_vms() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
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

        let tag = models::tag::create_tag(&pool, "prod", "#46d39a")
            .await
            .unwrap();
        let make_vm = |name: &str, state: VMState| {
            let pool = pool.clone();
            let name = name.to_owned();
            let tag_id = tag.id;
            async move {
                let mut new = models::vm::VmNew::new(name, WorkerArch::Amd64);
                new.state = state;
                let vm = models::vm::create(&pool, new).await.unwrap();
                if state == VMState::Revoked {
                    models::vm::revoke(&pool, vm.id).await.unwrap();
                }
                models::tag::set_vm_tags(&pool, vm.id, &[tag_id])
                    .await
                    .unwrap();
                vm.id
            }
        };
        let pending = make_vm("pending", VMState::Pending).await;
        let active = make_vm("active", VMState::Active).await;
        let offline = make_vm("offline", VMState::Offline).await;
        let revoked = make_vm("revoked", VMState::Revoked).await;

        let sched = ScheduledCommand {
            id: Uuid::new_v4(),
            name: "by-tag".into(),
            enabled: true,
            target_kind: "tag".into(),
            target_vm_id: None,
            target_tag_id: Some(tag.id),
            task_kind: "command".into(),
            action_name: None,
            params: json!({}),
            command: Some("ls".into()),
            cron_expression: "0 3 * * *".into(),
            last_run_at: None,
            run_base_at: None,
            created_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let targets: Vec<Uuid> = resolve_schedule_targets(&pool, &sched)
            .await
            .into_iter()
            .map(|vm| vm.id)
            .collect();
        assert_eq!(targets.len(), 2);
        assert!(targets.contains(&active), "active VM is targeted");
        assert!(targets.contains(&offline), "offline VM is targeted");
        assert!(!targets.contains(&pending), "pending VM is skipped");
        assert!(!targets.contains(&revoked), "revoked VM is skipped");
    }

    /// M-4: the scheduler must not bypass the exec-mode gate the API
    /// enforces — a whitelist VM targeted by a schedule *command* gets NO
    /// task created, and custom actions need custom/unrestricted mode.
    #[test]
    fn scheduler_honours_the_exec_mode_gate() {
        // Free commands: unrestricted only — whitelist and custom are skipped.
        let command = schedule("command", None);
        assert!(
            !schedule_allowed_on(&command, &vm_with(ExecMode::Whitelist)),
            "a whitelist VM targeted by a schedule command gets no task"
        );
        assert!(!schedule_allowed_on(&command, &vm_with(ExecMode::Custom)));
        assert!(schedule_allowed_on(
            &command,
            &vm_with(ExecMode::Unrestricted)
        ));

        // Custom actions (outside the built-in catalog): custom or
        // unrestricted, the same policy as create_custom_action_task.
        let custom = schedule("action", Some("deploy_app"));
        assert!(!schedule_allowed_on(&custom, &vm_with(ExecMode::Whitelist)));
        assert!(schedule_allowed_on(&custom, &vm_with(ExecMode::Custom)));
        assert!(schedule_allowed_on(
            &custom,
            &vm_with(ExecMode::Unrestricted)
        ));

        // Built-in actions run on any mode (the normal action validation
        // still applies).
        let builtin = schedule("action", Some("status"));
        for mode in [
            ExecMode::Whitelist,
            ExecMode::Custom,
            ExecMode::Unrestricted,
        ] {
            assert!(schedule_allowed_on(&builtin, &vm_with(mode)), "{mode:?}");
        }
    }

    #[tokio::test]
    async fn due_schedule_runs_enabled_custom_action_with_commands() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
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

        let config = crate::config::Config::default();
        let events = crate::services::task_events::TaskEvents::new();
        let bus = crate::routes::fleet::events::EventBus::new_default();

        let tag = models::tag::create_tag(&pool, "prod", "#46d39a")
            .await
            .unwrap();
        let mut vm_new = models::vm::VmNew::new("worker-sched", WorkerArch::Amd64);
        vm_new.state = VMState::Active;
        vm_new.exec_mode = ExecMode::Custom;
        let vm = models::vm::create(&pool, vm_new).await.unwrap();
        models::tag::set_vm_tags(&pool, vm.id, &[tag.id])
            .await
            .unwrap();
        let action = models::custom_action::create(
            &pool,
            models::custom_action::CustomActionNew {
                name: "restart-nginx".into(),
                description: String::new(),
                commands: vec![vec!["systemctl".into(), "restart".into(), "nginx".into()]],
                created_by: Some("admin".into()),
                tag_ids: vec![tag.id],
            },
        )
        .await
        .unwrap();
        let sched = models::scheduled_command::create(
            &pool,
            models::scheduled_command::ScheduledCommandNew {
                name: "nightly".into(),
                enabled: true,
                target_kind: "vm".into(),
                target_vm_id: Some(vm.id),
                target_tag_id: None,
                task_kind: "action".into(),
                action_name: Some(action.name.clone()),
                params: json!({}),
                command: None,
                cron_expression: "0 3 * * *".into(),
                created_by: None,
            },
        )
        .await
        .unwrap();
        let old = Utc::now() - chrono::Duration::days(2);
        make_schedule_due(&pool, sched.id, old).await;

        run_due_schedules(&pool, &config, &events, &bus).await;

        let rows: Vec<(Uuid, serde_json::Value)> = sqlx::query_as("SELECT id, payload FROM tasks")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "one task created for the due schedule");
        let (task_id, payload) = &rows[0];
        assert_eq!(payload["action"], action.name);
        assert_eq!(
            payload["commands"], action.commands,
            "custom action task must carry its fixed argv commands"
        );
        assert_eq!(payload["timeout"], config.default_task_timeout_seconds);

        let claimed = models::task::claim_next_task(&pool, vm.id).await.unwrap();
        assert!(
            claimed.cancelled.is_empty(),
            "claim must not cancel the scheduled custom action: {:?}",
            claimed.cancelled
        );
        let handed = claimed.task.expect("scheduled task handed to the worker");
        assert_eq!(handed.id, *task_id);
        assert_eq!(handed.status, models::enums::TaskStatus::Dispatched);

        // Disabled action: no new task.
        models::custom_action::update(
            &pool,
            action.id,
            models::custom_action::CustomActionPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        make_schedule_due(&pool, sched.id, old).await;
        run_due_schedules(&pool, &config, &events, &bus).await;
        let count: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count.0, 1, "disabled custom action must not create a task");

        // Removed tag: no new task.
        models::custom_action::update(
            &pool,
            action.id,
            models::custom_action::CustomActionPatch {
                enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        models::tag::set_vm_tags(&pool, vm.id, &[]).await.unwrap();
        make_schedule_due(&pool, sched.id, old).await;
        run_due_schedules(&pool, &config, &events, &bus).await;
        let count: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            count.0, 1,
            "custom action with a removed tag must not create a task"
        );
    }

    #[tokio::test]
    async fn unmodified_scheduled_tasks_of_every_kind_are_claimed() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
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

        let config = crate::config::Config::default();
        let events = crate::services::task_events::TaskEvents::new();
        let bus = crate::routes::fleet::events::EventBus::new_default();

        let tag = models::tag::create_tag(&pool, "prod-all", "#46d39a")
            .await
            .unwrap();
        let mut vm_new = models::vm::VmNew::new("worker-all-sched", WorkerArch::Amd64);
        vm_new.state = VMState::Active;
        vm_new.exec_mode = ExecMode::Unrestricted;
        let vm = models::vm::create(&pool, vm_new).await.unwrap();
        models::tag::set_vm_tags(&pool, vm.id, &[tag.id])
            .await
            .unwrap();
        let action = models::custom_action::create(
            &pool,
            models::custom_action::CustomActionNew {
                name: "restart-nginx".into(),
                description: String::new(),
                commands: vec![vec!["systemctl".into(), "restart".into(), "nginx".into()]],
                created_by: Some("admin".into()),
                tag_ids: vec![tag.id],
            },
        )
        .await
        .unwrap();

        let definitions = [
            ("sched-command", "command", None, json!({}), Some("echo hi")),
            (
                "sched-action-no-params",
                "action",
                Some("status"),
                json!({}),
                None,
            ),
            (
                "sched-action-params",
                "action",
                Some("restart_service"),
                json!({"service": "nginx"}),
                None,
            ),
            (
                "sched-custom-action",
                "action",
                Some(action.name.as_str()),
                json!({}),
                None,
            ),
        ];
        let old = Utc::now() - chrono::Duration::days(2);
        for (name, task_kind, action_name, params, command) in definitions {
            let sched = models::scheduled_command::create(
                &pool,
                models::scheduled_command::ScheduledCommandNew {
                    name: name.into(),
                    enabled: true,
                    target_kind: "vm".into(),
                    target_vm_id: Some(vm.id),
                    target_tag_id: None,
                    task_kind: task_kind.into(),
                    action_name: action_name.map(str::to_owned),
                    params,
                    command: command.map(str::to_owned),
                    cron_expression: "0 3 * * *".into(),
                    created_by: None,
                },
            )
            .await
            .unwrap();
            make_schedule_due(&pool, sched.id, old).await;
        }

        run_due_schedules(&pool, &config, &events, &bus).await;

        let (created,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(created, 4, "one task per due schedule");

        let mut claimed_ids = Vec::new();
        for _ in 0..4 {
            let outcome = models::task::claim_next_task(&pool, vm.id).await.unwrap();
            assert!(
                outcome.cancelled.is_empty(),
                "unmodified scheduled tasks must not be cancelled: {:?}",
                outcome.cancelled
            );
            claimed_ids.push(outcome.task.expect("scheduled task handed out").id);
        }
        let rows: Vec<(Uuid,)> = sqlx::query_as("SELECT id FROM tasks")
            .fetch_all(&pool)
            .await
            .unwrap();
        for (id,) in rows {
            assert!(
                claimed_ids.contains(&id),
                "scheduled task {id} was not handed out"
            );
        }
    }

    async fn reset_schedule_test_db() -> Option<(sqlx::PgPool, tokio::sync::MutexGuard<'static, ()>)>
    {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return None;
        };
        let guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 8).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");
        Some((pool, guard))
    }

    async fn command_schedule(
        pool: &sqlx::PgPool,
        name: &str,
        target_kind: &str,
        target_vm_id: Option<Uuid>,
    ) -> ScheduledCommand {
        models::scheduled_command::create(
            pool,
            models::scheduled_command::ScheduledCommandNew {
                name: name.into(),
                enabled: true,
                target_kind: target_kind.into(),
                target_vm_id,
                target_tag_id: None,
                task_kind: "command".into(),
                action_name: None,
                params: json!({}),
                command: Some("echo hi".into()),
                cron_expression: "0 3 * * *".into(),
                created_by: None,
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn b4_model_update_clears_nullable_fields_and_sets_run_base() {
        let Some((pool, _guard)) = reset_schedule_test_db().await else {
            return;
        };
        let sched = command_schedule(&pool, "model-update", "vm", Some(Uuid::new_v4())).await;
        assert!(sched.run_base_at.is_none());

        let cleared = models::scheduled_command::update(
            &pool,
            sched.id,
            models::scheduled_command::ScheduledCommandPatch {
                command: None,
                clear_command: true,
                target_vm_id: None,
                clear_target_vm_id: true,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(cleared.command.is_none(), "explicit null clears command");
        assert!(
            cleared.target_vm_id.is_none(),
            "explicit null clears target_vm_id"
        );

        use chrono::DurationRound;
        let before = Utc::now()
            .duration_trunc(chrono::Duration::microseconds(1))
            .unwrap();
        let cron_changed = models::scheduled_command::update(
            &pool,
            sched.id,
            models::scheduled_command::ScheduledCommandPatch {
                cron_expression: Some("15 4 * * *".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            cron_changed.run_base_at.unwrap() >= before,
            "a cron change moves the next-run base"
        );

        let disabled = models::scheduled_command::update(
            &pool,
            sched.id,
            models::scheduled_command::ScheduledCommandPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            disabled.run_base_at, cron_changed.run_base_at,
            "disabling does not move the base"
        );
        let before_activation = Utc::now()
            .duration_trunc(chrono::Duration::microseconds(1))
            .unwrap();
        let reactivated = models::scheduled_command::update(
            &pool,
            sched.id,
            models::scheduled_command::ScheduledCommandPatch {
                enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            reactivated.run_base_at.unwrap() >= before_activation,
            "re-activation moves the next-run base"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn b4_concurrent_due_runs_create_one_task_per_vm() {
        let Some((pool, _guard)) = reset_schedule_test_db().await else {
            return;
        };
        let config = crate::config::Config::default();
        let events = crate::services::task_events::TaskEvents::new();
        let bus = crate::routes::fleet::events::EventBus::new_default();

        let mut vm_new = models::vm::VmNew::new("worker-concurrent", WorkerArch::Amd64);
        vm_new.state = VMState::Active;
        vm_new.exec_mode = ExecMode::Unrestricted;
        let vm = models::vm::create(&pool, vm_new).await.unwrap();
        let sched = command_schedule(&pool, "concurrent", "vm", Some(vm.id)).await;
        let old = Utc::now() - chrono::Duration::days(2);
        make_schedule_due(&pool, sched.id, old).await;

        tokio::join!(
            run_due_schedules(&pool, &config, &events, &bus),
            run_due_schedules(&pool, &config, &events, &bus)
        );

        let (tasks,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tasks, 1, "two concurrent hubs must create one task per VM");
        let (audits,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM audit_log WHERE event_type = 'scheduled_command'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audits, 1, "the task audit must follow the single claim");
    }

    #[tokio::test]
    async fn b4_failed_vm_does_not_block_or_rerun_the_other() {
        let Some((pool, _guard)) = reset_schedule_test_db().await else {
            return;
        };
        let config = crate::config::Config::default();
        let events = crate::services::task_events::TaskEvents::new();
        let bus = crate::routes::fleet::events::EventBus::new_default();

        let mut good_new = models::vm::VmNew::new("worker-good", WorkerArch::Amd64);
        good_new.state = VMState::Active;
        good_new.exec_mode = ExecMode::Unrestricted;
        let good = models::vm::create(&pool, good_new).await.unwrap();
        let mut bad_new = models::vm::VmNew::new("worker-bad", WorkerArch::Amd64);
        bad_new.state = VMState::Active;
        bad_new.exec_mode = ExecMode::Unrestricted;
        let bad = models::vm::create(&pool, bad_new).await.unwrap();

        sqlx::query(&format!(
            "CREATE OR REPLACE FUNCTION fail_bad_vm_audit() RETURNS trigger AS $$ \
             BEGIN IF NEW.vm_id = '{}' THEN RAISE EXCEPTION 'simulated audit failure'; \
             END IF; RETURN NEW; END; $$ LANGUAGE plpgsql",
            bad.id
        ))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER fail_bad_vm_audit BEFORE INSERT ON audit_log \
             FOR EACH ROW EXECUTE FUNCTION fail_bad_vm_audit()",
        )
        .execute(&pool)
        .await
        .unwrap();

        let sched = command_schedule(&pool, "partial-failure", "all_active", None).await;
        let old = Utc::now() - chrono::Duration::days(2);
        make_schedule_due(&pool, sched.id, old).await;
        run_due_schedules(&pool, &config, &events, &bus).await;

        let (total,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            total, 1,
            "the failed VM is rolled back, the other keeps its task"
        );
        let (good_tasks,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks WHERE vm_id = $1")
            .bind(good.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(good_tasks, 1);
        let (bad_audits,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM audit_log WHERE vm_id = $1")
                .bind(bad.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(bad_audits, 0);

        let row = models::scheduled_command::get(&pool, sched.id)
            .await
            .unwrap()
            .unwrap();
        assert!(row.last_run_at.is_some());
        assert!(row.last_run_at.unwrap() > old);

        // A second tick must not re-create the already committed task.
        run_due_schedules(&pool, &config, &events, &bus).await;
        let (after,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            after, 1,
            "the schedule is not rerun after its committed claim"
        );
    }

    #[tokio::test]
    async fn b4_all_active_logs_and_audits_skipped_offline_vms() {
        let Some((pool, _guard)) = reset_schedule_test_db().await else {
            return;
        };
        let config = crate::config::Config::default();
        let events = crate::services::task_events::TaskEvents::new();
        let bus = crate::routes::fleet::events::EventBus::new_default();

        let mut active_new = models::vm::VmNew::new("worker-active", WorkerArch::Amd64);
        active_new.state = VMState::Active;
        active_new.exec_mode = ExecMode::Unrestricted;
        let active = models::vm::create(&pool, active_new).await.unwrap();
        let mut offline_new = models::vm::VmNew::new("worker-offline", WorkerArch::Amd64);
        offline_new.state = VMState::Offline;
        let offline = models::vm::create(&pool, offline_new).await.unwrap();

        let sched = command_schedule(&pool, "all-active", "all_active", None).await;
        let old = Utc::now() - chrono::Duration::days(2);
        make_schedule_due(&pool, sched.id, old).await;
        run_due_schedules(&pool, &config, &events, &bus).await;

        let rows: Vec<(Uuid,)> = sqlx::query_as("SELECT vm_id FROM tasks")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, active.id);
        assert_ne!(rows[0].0, offline.id);

        let audit: Option<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT event_type, detail FROM audit_log \
             WHERE event_type = 'schedule_skipped' AND detail->>'schedule_id' = $1",
        )
        .bind(sched.id.to_string())
        .fetch_optional(&pool)
        .await
        .unwrap();
        let (event_type, detail) = audit.expect("skipped offline VMs must be audited");
        assert_eq!(event_type, "schedule_skipped");
        assert_eq!(detail["skipped_offline_vms"], json!(1));
    }

    #[tokio::test]
    async fn b4_stale_schedule_row_after_cron_change_is_not_claimed() {
        let Some((pool, _guard)) = reset_schedule_test_db().await else {
            return;
        };
        let config = crate::config::Config::default();
        let events = crate::services::task_events::TaskEvents::new();
        let bus = crate::routes::fleet::events::EventBus::new_default();

        let mut vm_new = models::vm::VmNew::new("worker-stale", WorkerArch::Amd64);
        vm_new.state = VMState::Active;
        vm_new.exec_mode = ExecMode::Unrestricted;
        let vm = models::vm::create(&pool, vm_new).await.unwrap();
        let sched = command_schedule(&pool, "stale-cron-change", "vm", Some(vm.id)).await;
        let old = Utc::now() - chrono::Duration::days(2);
        make_schedule_due(&pool, sched.id, old).await;

        // The sweep read the due row before the cron change landed.
        let stale = models::scheduled_command::get(&pool, sched.id)
            .await
            .unwrap()
            .unwrap();
        let updated = models::scheduled_command::update(
            &pool,
            sched.id,
            models::scheduled_command::ScheduledCommandPatch {
                cron_expression: Some("15 4 * * *".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_ne!(
            updated.updated_at, stale.updated_at,
            "the cron update must move updated_at"
        );

        run_due_schedule(&pool, &config, &events, &bus, &stale, Utc::now()).await;

        let (tasks,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tasks, 0, "a stale schedule row must not claim a task");
        let current = models::scheduled_command::get(&pool, sched.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            current.last_run_at, stale.last_run_at,
            "the stale claim must not mark the schedule as run"
        );
    }
}
