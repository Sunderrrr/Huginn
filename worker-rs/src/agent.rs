//! Runs the worker's main loop: it heartbeats the hub, pulls tasks, executes
//! them (whitelisted actions via fixed argv, free commands via a shell ONLY in
//! the hub-gated unrestricted mode, updates via the update module, uninstall),
//! and reports results. Pulling over an outbound connection keeps workers
//! usable behind NAT. Mirrors Go `internal/agent`.

use crate::config::{self, ExecMode, State};
use crate::exec::{ExecResult, Runner};
use crate::hubclient::{Client, HeartbeatRequest, Task, TaskResult};
use crate::update::{Hook, Spec, Updater};
use crate::whitelist;
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex};

/// How many times an idempotent action is tried before its last result is
/// reported. Non-idempotent actions are always tried once.
const MAX_ACTION_ATTEMPTS: usize = 3;

/// Caps the backoff applied when the queue is empty, so an idle worker does
/// not hammer the hub.
const MAX_IDLE_POLL_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct LocalCap {
    /// Ceiling fixed from the state file or adopted from the first known
    /// heartbeat mode. None means not fixed yet (applied mode is whitelist).
    mode: Option<ExecMode>,
    /// True while an adopted ceiling still has to be written to worker.json.
    needs_persist: bool,
}

pub struct Agent {
    pub client: Option<Arc<Client>>,
    pub runner: Arc<dyn Runner>,
    pub state: Arc<Mutex<State>>,
    /// The --state-dir this worker runs with (widens the Obscura install
    /// search for browser tasks). Read only on Linux — the only OS where
    /// browser tasks execute.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub state_dir: Arc<String>,
    pub heartbeat_interval: Duration,
    pub poll_interval: Duration,
    /// How long the hub holds an empty /tasks/next request. 0 disables
    /// long-polling (falls back to immediate-return polling with backoff).
    pub long_poll_seconds: u64,
    /// First delay between retries of an idempotent action (doubled each
    /// attempt, capped at 8s).
    pub retry_backoff_base: Duration,
    shutdown: watch::Receiver<()>,
    /// Local execution ceiling: min(local cap, hub mode) is applied.
    local_cap: Mutex<LocalCap>,
    /// The VM's exec mode as last reported by the hub heartbeat (unknown or
    /// empty counts as whitelist).
    received_mode: Mutex<ExecMode>,
}

impl Agent {
    pub fn new(
        client: Arc<Client>,
        state: State,
        state_dir: &str,
        shutdown: watch::Receiver<()>,
    ) -> Self {
        let local_cap = LocalCap {
            mode: state.max_exec_mode,
            needs_persist: false,
        };
        Self {
            client: Some(client),
            runner: Arc::new(crate::exec::CommandRunner),
            state: Arc::new(Mutex::new(state)),
            state_dir: Arc::new(state_dir.to_owned()),
            heartbeat_interval: Duration::from_secs(30),
            poll_interval: Duration::from_secs(2),
            long_poll_seconds: 25,
            retry_backoff_base: Duration::from_secs(1),
            shutdown,
            local_cap: Mutex::new(local_cap),
            received_mode: Mutex::new(ExecMode::Whitelist),
        }
    }

    /// Test constructor: no hub client, small retry base.
    #[allow(dead_code)] // used by tests; kept public for parity tooling
    pub fn without_client(runner: Arc<dyn Runner>, shutdown: watch::Receiver<()>) -> Self {
        Self {
            client: None,
            runner,
            state: Arc::new(Mutex::new(State::default())),
            state_dir: Arc::new(config::DEFAULT_STATE_DIR.to_string()),
            heartbeat_interval: Duration::from_secs(30),
            poll_interval: Duration::from_secs(2),
            long_poll_seconds: 25,
            retry_backoff_base: Duration::from_millis(1),
            shutdown,
            local_cap: Mutex::new(LocalCap::default()),
            received_mode: Mutex::new(ExecMode::Whitelist),
        }
    }

    #[cfg(test)]
    async fn set_exec_mode(&self, mode: String) {
        let mode = ExecMode::parse_or_whitelist(&mode);
        let mut cap = self.local_cap.lock().await;
        cap.mode = Some(mode);
        cap.needs_persist = false;
        *self.received_mode.lock().await = mode;
    }

    async fn get_exec_mode(&self) -> ExecMode {
        let cap = self
            .local_cap
            .lock()
            .await
            .mode
            .unwrap_or(ExecMode::Whitelist);
        let received = *self.received_mode.lock().await;
        cap.min(received)
    }

    async fn refusal_message(&self, required: ExecMode, kind: &str, hub_message: &str) -> String {
        let received = *self.received_mode.lock().await;
        if received < required {
            return hub_message.to_string();
        }
        let cap = self
            .local_cap
            .lock()
            .await
            .mode
            .unwrap_or(ExecMode::Whitelist);
        format!(
            "worker refused {kind}: local max_exec_mode is {cap}; run as root on the VM: huginn-worker set-max-exec-mode {required} --state-dir {}",
            self.state_dir
        )
    }

    /// Runs until shutdown is signalled or an update requires a restart (in
    /// which case it returns Ok so the supervisor relaunches the new binary).
    pub async fn run(self: Arc<Self>) -> Result<(), String> {
        self.heartbeat().await;

        let hb = self.clone();
        let mut shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(hb.heartbeat_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => hb.heartbeat().await,
                    _ = shutdown.changed() => return,
                }
            }
        });

        let mut interval = self.poll_interval;
        loop {
            if self.shutdown_has_fired() {
                return Ok(());
            }
            let (did_work, restart) = self.poll_once().await;
            if restart {
                return Ok(()); // exit 0 so systemd relaunches the (new) binary
            }
            if self.long_poll_seconds > 0 {
                // The hub already blocked for us; loop straight back unless we
                // hit an error (did_work is false on both "no task" and
                // "error"), in which case a short pause avoids a tight loop.
                if !did_work && !self.sleep(self.poll_interval).await {
                    return Ok(());
                }
                continue;
            }
            // Immediate-return polling: back off when idle.
            if did_work {
                interval = self.poll_interval;
            } else if interval < MAX_IDLE_POLL_INTERVAL {
                interval = (interval * 2).min(MAX_IDLE_POLL_INTERVAL);
            }
            if !self.sleep(interval).await {
                return Ok(());
            }
        }
    }

    fn shutdown_has_fired(&self) -> bool {
        matches!(self.shutdown.has_changed(), Ok(true) | Err(_))
    }

    /// Waits for `d` or until shutdown. Returns true if the full duration
    /// elapsed, false if shutdown came first.
    async fn sleep(&self, d: Duration) -> bool {
        let mut rx = self.shutdown.clone();
        tokio::select! {
            _ = tokio::time::sleep(d) => true,
            _ = rx.changed() => false,
        }
    }

    async fn heartbeat(&self) {
        let Some(client) = self.client.clone() else {
            return;
        };
        // Local ceiling from worker.json, shown in the dashboard; the hub
        // never uses it to authorize anything.
        let max_exec_mode = self
            .local_cap
            .lock()
            .await
            .mode
            .map(|mode| mode.as_str().to_string());
        let resp = match client
            .heartbeat(HeartbeatRequest {
                worker_version: config::VERSION.into(),
                browser_engine_version: installed_engine_version(&self.state_dir),
                os_info: Some(crate::system_info::collect()),
                // The node's own address on the network the hub is reached
                // from — the hub would otherwise keep the NAT/bridge address
                // it saw at enrollment, which is ambiguous (podman allocates
                // the same subnets on different hosts).
                ip_address: crate::hubclient::outbound_ip(client.base_url()).unwrap_or_default(),
                max_exec_mode,
            })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("huginn-worker: heartbeat failed: {e}");
                return;
            }
        };
        let known_received = ExecMode::parse(&resp.exec_mode);
        let received = known_received.unwrap_or(ExecMode::Whitelist);
        self.sync_local_cap(known_received).await;
        *self.received_mode.lock().await = received;
        // Always re-derive the allowlist from the hub's CURRENT list: a
        // non-empty safe list replaces the built-in defaults, so an admin can
        // remove a default domain. An empty list falls back to the defaults.
        {
            let mut validated = Vec::new();
            for d in &resp.allowed_release_domains {
                if is_safe_release_domain(d) && !validated.contains(d) {
                    validated.push(d.clone());
                }
            }
            let domains = if !validated.is_empty() {
                validated
            } else {
                if !resp.allowed_release_domains.is_empty() {
                    eprintln!(
                        "huginn-worker: warning: hub allowed_release_domains {:?} has no safe domain; using defaults",
                        resp.allowed_release_domains
                    );
                }
                config::DEFAULT_ALLOWED_RELEASE_DOMAINS
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            };
            let mut state = self.state.lock().await;
            state.allowed_release_domains = Some(domains);
        }
    }

    /// Re-reads the state file just before adopting or writing the cap: an
    /// operator may have changed `max_exec_mode` since startup or since the
    /// last failed write. If the state lock is busy, adopt and write nothing
    /// this heartbeat; the next one retries.
    async fn sync_local_cap(&self, known_received: Option<ExecMode>) {
        let path = config::state_path(self.state_dir.as_str());
        let mut cap = self.local_cap.lock().await;
        let mut persisting = false;
        let result = config::with_state_lock(&path, false, |state| {
            if let Some(file_cap) = state.max_exec_mode {
                cap.mode = Some(file_cap);
                cap.needs_persist = false;
                return Ok(((), false));
            }
            if cap.mode.is_none() {
                if let Some(mode) = known_received {
                    cap.mode = Some(mode);
                    cap.needs_persist = true;
                }
            }
            if !cap.needs_persist {
                return Ok(((), false));
            }
            let Some(mode) = cap.mode else {
                return Ok(((), false));
            };
            state.max_exec_mode = Some(mode);
            persisting = true;
            Ok(((), true))
        });
        match result {
            Ok(Some(())) => {
                if persisting {
                    cap.needs_persist = false;
                }
            }
            Ok(None) => {}
            Err(e) => eprintln!(
                "huginn-worker: warning: could not sync max_exec_mode with state file: {e}"
            ),
        }
    }

    /// Fetches and runs at most one task. Returns (handled a task, restart
    /// needed after an update).
    async fn poll_once(&self) -> (bool, bool) {
        let Some(client) = self.client.clone() else {
            return (false, false);
        };
        let task = match client.poll_next_task(self.long_poll_seconds as i64).await {
            Ok(Some(t)) => t,
            Ok(None) => return (false, false),
            Err(e) => {
                eprintln!("huginn-worker: poll failed: {e}");
                return (false, false);
            }
        };
        eprintln!(
            "huginn-worker: running task {} ({})",
            task.id, task.task_type
        );
        let task_id = task.id.clone();
        let attempt = task.attempt;
        let (mut result, restart) = self.dispatch(task).await;
        result.attempt = attempt;
        if let Err(e) = client.submit_result(&task_id, result).await {
            eprintln!("huginn-worker: submit result failed: {e}");
            return (true, false);
        }
        (true, restart)
    }

    async fn dispatch(&self, task: Task) -> (TaskResult, bool) {
        match task.task_type.as_str() {
            "action" => (self.run_action(&task).await, false),
            "command" => (self.run_command(&task).await, false),
            "update" => self.run_update(&task).await,
            "uninstall" => (self.run_uninstall().await, false),
            // Browser automation is Linux-only: the worker drives a local
            // Obscura headless-browser process over CDP. Every other OS
            // answers a clean failure instead of queue-losing.
            "browser" => {
                #[cfg(target_os = "linux")]
                {
                    (
                        crate::browser::run_browser_task(&task, &self.state_dir).await,
                        false,
                    )
                }
                #[cfg(not(target_os = "linux"))]
                {
                    (failure("browser not supported on this OS"), false)
                }
            }
            // Engine install (admin-triggered, hub-pinned version + SHA-256):
            // downloads the Obscura release into the Huginn-managed root.
            // Linux-only with the rest of the browser feature.
            "browser_install" => {
                #[cfg(target_os = "linux")]
                {
                    (
                        crate::browser::run_browser_install_task(&task, &self.state_dir).await,
                        false,
                    )
                }
                #[cfg(not(target_os = "linux"))]
                {
                    (failure("browser not supported on this OS"), false)
                }
            }
            other => (failure(&format!("unknown task type: {other}")), false),
        }
    }

    async fn run_action(&self, task: &Task) -> TaskResult {
        // A name the worker doesn't know built-in is an admin-defined custom
        // command: its fixed argv rides in the task payload, gated on the VM's
        // exec mode.
        if !whitelist::known(&task.action_name) {
            return self.run_custom(task).await;
        }
        let params = string_params(task.payload.get("params"));
        let argv = match whitelist::build_argv_checked(&task.action_name, &params) {
            Ok(a) => a,
            Err(e) => return failure(&e.to_string()),
        };
        let timeout = task_timeout(&task.payload);
        let attempts = if whitelist::idempotent(&task.action_name) {
            MAX_ACTION_ATTEMPTS
        } else {
            1
        };

        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let result = match self.runner.run(argv.clone(), timeout, 0).await {
                Ok(res) => from_exec_result(res),
                Err(e) => failure(&e.to_string()),
            };
            if result.status == "succeeded" || attempt >= attempts {
                return result;
            }
            // Transient failure on an idempotent action (e.g. an apt mirror
            // briefly down): back off and retry. Re-running is side-effect-free.
            if !self.sleep(self.retry_backoff(attempt)).await {
                return result; // shutdown — report what we have
            }
        }
    }

    /// Exponential delay (base, 2×base, 4×base…) capped at 8s.
    fn retry_backoff(&self, attempt: usize) -> Duration {
        let base = if self.retry_backoff_base.is_zero() {
            Duration::from_secs(1)
        } else {
            self.retry_backoff_base
        };
        (base * (1 << (attempt - 1).min(20))).min(Duration::from_secs(8))
    }

    async fn run_command(&self, task: &Task) -> TaskResult {
        // Local defense in depth: the applied mode is min(local cap, hub mode).
        if self.get_exec_mode().await < ExecMode::Unrestricted {
            let msg = self
                .refusal_message(
                    ExecMode::Unrestricted,
                    "free command",
                    "worker refused free command: unrestricted mode not enabled",
                )
                .await;
            return failure(&msg);
        }
        let command = as_string(task.payload.get("command"));
        if command.is_empty() {
            return failure("empty command");
        }
        // Free-command mode is the explicit, hub-gated, audited
        // "unrestricted" path; using a shell here is intentional. The
        // whitelist path never does this. The interpreter is OS-dependent
        // (sh on Linux, PowerShell on Windows) and the command always rides
        // in a single argv element.
        let argv = crate::exec::shell_argv(&crate::exec::unrestricted_shell(), &command);
        match self.runner.run(argv, task_timeout(&task.payload), 0).await {
            Ok(res) => from_exec_result(res),
            Err(e) => failure(&e.to_string()),
        }
    }

    /// Runs an admin-defined custom command: an ordered list of fixed argv
    /// vectors supplied by the hub in the task payload, each executed WITHOUT
    /// a shell. Commands run in sequence and stop at the first failure; the
    /// combined output is reported. Like free commands, the worker
    /// independently gates this on having observed 'custom' (or
    /// 'unrestricted') exec mode.
    async fn run_custom(&self, task: &Task) -> TaskResult {
        let mode = self.get_exec_mode().await;
        if mode < ExecMode::Custom {
            let msg = self
                .refusal_message(
                    ExecMode::Custom,
                    "custom command",
                    "worker refused custom command: custom mode not enabled",
                )
                .await;
            return failure(&msg);
        }
        let commands = match task.payload.get("commands") {
            None => return failure("custom command has no commands"),
            Some(v) => match argv_list(Some(v)) {
                Some(c) if !c.is_empty() => c,
                Some(_) => return failure("custom command has no commands"),
                // A non-string argv element: reject rather than silently run
                // a different command than the admin defined.
                None => return failure("custom command has a non-string argv element"),
            },
        };
        let timeout = task_timeout(&task.payload);
        let mut stdout = String::new();
        let mut stderr = String::new();
        for (i, argv) in commands.iter().enumerate() {
            if argv.is_empty() {
                continue;
            }
            let res = match self.runner.run(argv.clone(), timeout, 0).await {
                Ok(r) => r,
                Err(e) => {
                    stderr.push_str(&e.to_string());
                    return task_result("failed", None, stdout, stderr);
                }
            };
            // Label each step so a multi-command result is readable.
            stdout.push_str(&format!("$ {}\n", argv.join(" ")));
            stdout.push_str(&res.stdout);
            stderr.push_str(&res.stderr);
            if res.timed_out {
                return task_result("timeout", Some(res.exit_code), stdout, stderr);
            }
            if res.exit_code != 0 {
                // Stop at the first failing command (sequential, fail-fast).
                stderr.push_str(&format!(
                    "command {}/{} failed (exit {})\n",
                    i + 1,
                    commands.len(),
                    res.exit_code
                ));
                return task_result("failed", Some(res.exit_code), stdout, stderr);
            }
        }
        task_result("succeeded", Some(0), stdout, stderr)
    }

    async fn run_update(&self, task: &Task) -> (TaskResult, bool) {
        let binary_path = self.state.lock().await.binary_location();
        let allowed_domains = self.state.lock().await.allowed_domains();
        let ca_cert_path = self.state.lock().await.ca_cert_path.clone();
        let spec = Spec {
            binary_url: as_string(task.payload.get("binary_url")),
            checksums_url: as_string(task.payload.get("checksums_url")),
            asset_name: as_string(task.payload.get("asset_name")),
            version: as_string(task.payload.get("target_version")),
            binary_path: binary_path.clone(),
        };
        let version = spec.version.clone();
        // Health check validates the freshly swapped binary. No explicit
        // restart (parity with Go): exit 0 lets systemd relaunch the new one.
        let bin = binary_path.clone();
        let health: Hook = Arc::new(move || {
            let bin = bin.clone();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    run_healthcheck_sync(&bin, &["healthcheck"], Duration::from_secs(30))
                })
                .await
                .map_err(|e| e.to_string())?
            })
        });
        let updater =
            match Updater::try_new(allowed_domains, None, Some(health), ca_cert_path.as_deref()) {
                Ok(updater) => updater.with_state_path(config::state_path(self.state_dir.as_str())),
                Err(e) => return (failure(&format!("update failed: {e}")), false),
            };
        match updater.apply(spec).await {
            Ok(()) => (
                TaskResult {
                    status: "succeeded".into(),
                    exit_code: Some(0),
                    stdout: format!("updated to {version}"),
                    ..Default::default()
                },
                true,
            ),
            Err(e) => (failure(&format!("update failed: {e}")), false),
        }
    }

    /// Removes the worker service and binary from the host. Best-effort
    /// cleanup triggered before VM revocation.
    async fn run_uninstall(&self) -> TaskResult {
        #[cfg(unix)]
        {
            let _ = run_raw("systemctl", &["stop", "huginn-worker"]);
            let _ = run_raw("systemctl", &["disable", "huginn-worker"]);
            let _ = std::fs::remove_file("/etc/systemd/system/huginn-worker.service");
            let _ = run_raw("systemctl", &["daemon-reload"]);
        }
        #[cfg(windows)]
        {
            // Stops and deletes the SCM service. Deleting a running exe
            // below can fail (a live image can't be deleted on Windows) —
            // best-effort, like the rest of this cleanup.
            if let Err(e) = crate::service::uninstall() {
                eprintln!("huginn-worker: uninstall service: {e}");
            }
        }
        let binary_path = self.state.lock().await.binary_location();
        let _ = std::fs::remove_file(&binary_path);
        let _ = std::fs::remove_dir_all(config::DEFAULT_STATE_DIR);
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut notes =
            Vec::from(["worker service removed, binary and state cleaned up".to_owned()]);
        // The browser engine (Obscura) lives under its own managed roots;
        // uninstall it with the rest (Linux only — the feature answers
        // "not supported" everywhere else, leaving nothing to clean).
        #[cfg(target_os = "linux")]
        {
            for root in crate::browser::uninstall_cleanup(&self.state_dir) {
                notes.push(format!("browser engine removed: {root}"));
            }
        }
        TaskResult {
            status: "succeeded".into(),
            exit_code: Some(0),
            stdout: notes.join("; "),
            ..Default::default()
        }
    }
}

// --- helpers ---

fn task_result(status: &str, exit_code: Option<i32>, stdout: String, stderr: String) -> TaskResult {
    TaskResult {
        status: status.into(),
        exit_code,
        stdout,
        stderr,
        ..Default::default()
    }
}

fn from_exec_result(res: ExecResult) -> TaskResult {
    let status = if res.timed_out {
        "timeout"
    } else if res.exit_code != 0 {
        "failed"
    } else {
        "succeeded"
    };
    TaskResult {
        status: status.into(),
        exit_code: Some(res.exit_code),
        stdout: res.stdout,
        stderr: res.stderr,
        ..Default::default()
    }
}

fn failure(msg: &str) -> TaskResult {
    TaskResult {
        status: "failed".into(),
        error: msg.into(),
        ..Default::default()
    }
}

fn task_timeout(payload: &serde_json::Map<String, Value>) -> Duration {
    match payload.get("timeout").and_then(Value::as_f64) {
        // Clamp: 1e300/inf made Duration::from_secs_f64 panic — a hostile hub
        // could crash-loop the worker. Same clamp class as the hub's longpoll.
        Some(v) if v > 0.0 && v.is_finite() => Duration::from_secs_f64(v.clamp(1.0, 86_400.0)),
        _ => Duration::from_secs(60),
    }
}

fn string_params(v: Option<&Value>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(Value::Object(m)) = v {
        for (k, val) in m {
            if let Some(s) = val.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

/// Custom-command argv, or None if the payload is malformed (a non-string
/// element used to be silently dropped, executing a DIFFERENT command than
/// the admin defined — reject instead).
fn argv_list(v: Option<&Value>) -> Option<Vec<Vec<String>>> {
    match v {
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Array(argv) if argv.iter().all(Value::is_string) => out.push(
                        argv.iter()
                            .map(|s| s.as_str().unwrap().to_string())
                            .collect(),
                    ),
                    _ => return None,
                }
            }
            Some(out)
        }
        _ => None,
    }
}

/// The installed Obscura engine version, or `None` when the node has no
/// engine. The engine is a Linux-only feature (the `browser` module is
/// compiled out elsewhere), so the answer is `None` on Windows.
#[cfg(target_os = "linux")]
fn installed_engine_version(state_dir: &str) -> Option<String> {
    crate::browser::installed_version(state_dir)
}

#[cfg(not(target_os = "linux"))]
fn installed_engine_version(_state_dir: &str) -> Option<String> {
    None
}

fn as_string(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_string()
}

/// An update host must be a public FQDN — never a private/loopback/VPN IP.
/// The old string denylist was enumerable: RFC1918, CGNAT (100.64/10, VPN
/// overlays), IPv6 ULA/link-local and the bracketed `[::1]` all passed, so a
/// compromised hub could SSRF-pivot the worker into the internal network and
/// serve a matching checksum → RCE on the fleet.
fn is_safe_release_domain(raw: &str) -> bool {
    let h = raw.trim().to_lowercase();
    if h.is_empty() || h.contains('/') || h.starts_with('[') {
        return false;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    // CGNAT 100.64.0.0/10
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64))
            }
            std::net::IpAddr::V6(v6) => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    // fe80::/10 link-local
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    // fc00::/7 unique-local
                    || (v6.segments()[0] & 0xfe00) == 0xfc00)
            }
        };
    }
    !(h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.split('.').count() < 2)
}

/// Synchronous supervisor helper (unix only — the Windows path uses the
/// windows-service crate instead of shelling out).
#[cfg(unix)]
fn run_raw(name: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    // PATH is pinned: `systemctl` is looked up in the CHILD's PATH and the
    // worker runs as root.
    std::process::Command::new(name)
        .args(args)
        .env("PATH", crate::exec::SAFE_PATH)
        .output()
}

fn run_healthcheck_sync(binary: &str, args: &[&str], timeout: Duration) -> Result<(), String> {
    const HEALTHCHECK_OUTPUT_CAP: u64 = 64 * 1024;
    /// How long we wait for the output readers once the child is gone.
    const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

    let mut command = std::process::Command::new(binary);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // Own process group: a timed-out health check must take its whole
    // descendant tree down with it (a grandchild holding the pipe open
    // would otherwise keep the readers blocked).
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|e| e.to_string())?;

    // Drain both pipes on their own threads (a full pipe would block the
    // child), each capped so a chatty binary cannot exhaust memory.
    let (tx, rx) = std::sync::mpsc::channel::<(bool, Vec<u8>)>();
    let tx_stdout = tx.clone();
    let tx_stderr = tx;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout_pipe.as_mut() {
            let _ = std::io::Read::take(s, HEALTHCHECK_OUTPUT_CAP).read_to_end(&mut buf);
        }
        let _ = tx_stdout.send((true, buf));
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr_pipe.as_mut() {
            let _ = std::io::Read::take(s, HEALTHCHECK_OUTPUT_CAP).read_to_end(&mut buf);
        }
        let _ = tx_stderr.send((false, buf));
    });

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if std::time::Instant::now() >= deadline {
            // Kill the health check AND its process group — a hung binary
            // must not survive the task (it would run with the worker's
            // privileges).
            #[cfg(unix)]
            {
                let pid = child.id();
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("health check timed out after {timeout:?}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    // Collect the captured output (bounded wait: a surviving grandchild
    // must not block the worker). Only stderr is reported — stdout of a
    // health check is not an error signal.
    let mut stderr = Vec::new();
    for _ in 0..2 {
        match rx.recv_timeout(DRAIN_TIMEOUT) {
            Ok((is_stdout, bytes)) => {
                if !is_stdout {
                    stderr = bytes;
                }
            }
            Err(_) => break,
        }
    }
    match status {
        Some(status) if status.success() => Ok(()),
        Some(_) => Err(format!(
            "health check failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        )),
        None => Err("health check produced no status".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::BoxFuture;
    use std::sync::Mutex as StdMutex;

    // A fake runner that records the argv it was asked to run.
    struct FakeRunner {
        got_argv: Arc<StdMutex<Option<Vec<String>>>>,
        result: ExecResult,
    }
    impl FakeRunner {
        fn new(result: ExecResult) -> Self {
            Self {
                got_argv: Arc::new(StdMutex::new(None)),
                result,
            }
        }
        fn argv(&self) -> Option<Vec<String>> {
            self.got_argv.lock().unwrap().clone()
        }
    }
    impl Runner for FakeRunner {
        fn run(
            &self,
            argv: Vec<String>,
            _timeout: Duration,
            _max_output: usize,
        ) -> BoxFuture<'static, std::io::Result<ExecResult>> {
            let got = self.got_argv.clone();
            let result = self.result.clone();
            Box::pin(async move {
                *got.lock().unwrap() = Some(argv);
                Ok(result)
            })
        }
    }

    // Returns a queued result per call (the last repeats); counts invocations.
    struct SeqRunner {
        results: Arc<Vec<ExecResult>>,
        calls: Arc<StdMutex<usize>>,
    }
    impl SeqRunner {
        fn new(results: Vec<ExecResult>) -> Self {
            Self {
                results: Arc::new(results),
                calls: Arc::new(StdMutex::new(0)),
            }
        }
        fn calls(&self) -> usize {
            *self.calls.lock().unwrap()
        }
    }
    impl Runner for SeqRunner {
        fn run(
            &self,
            _argv: Vec<String>,
            _timeout: Duration,
            _max_output: usize,
        ) -> BoxFuture<'static, std::io::Result<ExecResult>> {
            let results = self.results.clone();
            let calls = self.calls.clone();
            Box::pin(async move {
                let mut idx = calls.lock().unwrap();
                let i = (*idx).min(results.len().saturating_sub(1));
                *idx += 1;
                Ok(results[i].clone())
            })
        }
    }

    fn exec(code: i32) -> ExecResult {
        ExecResult {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: code,
            timed_out: false,
        }
    }

    fn test_agent(runner: Arc<dyn Runner>) -> (Agent, watch::Sender<()>) {
        let (tx, rx) = watch::channel(());
        (Agent::without_client(runner, rx), tx)
    }

    fn task(id: &str, r#type: &str, action: &str, payload: Value) -> Task {
        Task {
            id: id.into(),
            task_type: r#type.into(),
            action_name: action.into(),
            payload: payload.as_object().cloned().unwrap_or_default(),
            attempt: None,
        }
    }

    fn custom_task(commands: Vec<Vec<&str>>) -> Task {
        let cmds: Vec<Value> = commands
            .iter()
            .map(|c| Value::Array(c.iter().map(|s| Value::from(*s)).collect()))
            .collect();
        task(
            "t",
            "action",
            "custom-x",
            serde_json::json!({"commands": cmds}),
        )
    }

    /// A health check that hangs must be KILLED, not left running as a root
    /// process, and must fail the update.
    #[test]
    fn health_check_kills_a_hanging_child() {
        // A real binary that hangs, instead of a script file: executing a
        // file the test just wrote can fail with ETXTBSY (the file is open
        // for execution) and leaves a process behind when it does.
        let started = std::time::Instant::now();
        let err = run_healthcheck_sync("/bin/sleep", &["300"], Duration::from_millis(300))
            .expect_err("a hanging health check must fail");
        assert!(err.contains("timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the health check must return promptly, took {:?}",
            started.elapsed()
        );
    }

    /// A health check that succeeds is reported as such.
    #[test]
    fn health_check_accepts_a_successful_child() {
        // A real binary that exits 0 (no script file to execute).
        run_healthcheck_sync("/bin/true", &[], Duration::from_secs(10))
            .expect("the health check must succeed");
    }

    #[tokio::test]
    async fn idempotent_action_retries_then_succeeds() {
        let runner = Arc::new(SeqRunner::new(vec![exec(1), exec(0)]));
        let (a, _guard) = test_agent(runner.clone());
        let t = task(
            "t",
            "action",
            "list_upgradable_packages",
            serde_json::json!({}),
        );
        let res = a.run_action(&t).await;
        assert_eq!(res.status, "succeeded", "want succeeded after retry");
        assert_eq!(runner.calls(), 2, "one retry expected");
    }

    #[tokio::test]
    async fn idempotent_action_gives_up_after_max_attempts() {
        let runner = Arc::new(SeqRunner::new(vec![exec(1)]));
        let (a, _guard) = test_agent(runner.clone());
        let t = task("t", "action", "status", serde_json::json!({}));
        let res = a.run_action(&t).await;
        assert_eq!(res.status, "failed");
        assert_eq!(runner.calls(), MAX_ACTION_ATTEMPTS);
    }

    #[tokio::test]
    async fn custom_command_runs_sequence_in_custom_mode() {
        let runner = Arc::new(SeqRunner::new(vec![exec(0), exec(0)]));
        let (a, _guard) = test_agent(runner.clone());
        a.set_exec_mode("custom".into()).await;
        let t = custom_task(vec![
            vec!["systemctl", "restart", "nginx"],
            vec!["echo", "done"],
        ]);
        let res = a.run_action(&t).await;
        assert_eq!(res.status, "succeeded");
        assert_eq!(runner.calls(), 2, "both commands ran");
    }

    #[tokio::test]
    async fn custom_command_stops_at_first_failure() {
        let runner = Arc::new(SeqRunner::new(vec![exec(3), exec(0)]));
        let (a, _guard) = test_agent(runner.clone());
        a.set_exec_mode("custom".into()).await;
        let t = custom_task(vec![vec!["false"], vec!["echo", "never"]]);
        let res = a.run_action(&t).await;
        assert_eq!(res.status, "failed");
        assert_eq!(runner.calls(), 1, "stop at first failure");
    }

    #[tokio::test]
    async fn custom_command_refused_outside_custom_mode() {
        let runner = Arc::new(FakeRunner::new(exec(0)));
        let (a, _guard) = test_agent(runner.clone());
        let t = custom_task(vec![vec!["systemctl", "restart", "nginx"]]);
        let res = a.run_action(&t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
    }

    #[tokio::test]
    async fn non_idempotent_action_not_retried() {
        let runner = Arc::new(SeqRunner::new(vec![exec(1)]));
        let (a, _guard) = test_agent(runner.clone());
        let t = task("t", "action", "apt_upgrade", serde_json::json!({}));
        let res = a.run_action(&t).await;
        assert_eq!(res.status, "failed");
        assert_eq!(runner.calls(), 1, "no retry for mutating action");
    }

    #[tokio::test]
    async fn dispatch_action_uses_whitelist_argv() {
        let runner = Arc::new(FakeRunner::new(ExecResult {
            exit_code: 0,
            stdout: "linux".into(),
            ..Default::default()
        }));
        let (a, _guard) = test_agent(runner.clone());
        let t = task("t1", "action", "status", serde_json::json!({}));
        let (res, restart) = a.dispatch(t).await;
        assert!(!restart);
        assert_eq!(res.status, "succeeded");
        // The dispatch must hand the runner exactly this OS's whitelisted
        // argv (uname on Linux, powershell on Windows).
        let expected = whitelist::build_argv_checked("status", &HashMap::new()).unwrap();
        assert_eq!(runner.argv(), Some(expected));
    }

    #[tokio::test]
    async fn dispatch_unknown_action_fails() {
        let runner = Arc::new(FakeRunner::new(exec(0)));
        let (a, _guard) = test_agent(runner.clone());
        let t = task("t1", "action", "nope", serde_json::json!({}));
        let (res, _) = a.dispatch(t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner should not be invoked");
    }

    #[tokio::test]
    async fn dispatch_command_uses_shell_when_unrestricted() {
        let runner = Arc::new(FakeRunner::new(exec(0)));
        let (a, _guard) = test_agent(runner.clone());
        a.set_exec_mode("unrestricted".into()).await;
        let t = task(
            "t1",
            "command",
            "",
            serde_json::json!({"command": "echo hi"}),
        );
        a.dispatch(t).await;
        // The interpreter is OS-dependent (sh on Linux, PowerShell on
        // Windows) but the command is always the last, single argv element.
        let argv = runner.argv().expect("runner invoked");
        assert_eq!(
            argv,
            crate::exec::shell_argv(&crate::exec::unrestricted_shell(), "echo hi")
        );
        assert_eq!(argv.last().unwrap(), "echo hi");
    }

    #[tokio::test]
    async fn dispatch_command_refused_when_not_unrestricted() {
        let runner = Arc::new(FakeRunner::new(exec(0)));
        let (a, _guard) = test_agent(runner.clone());
        let t = task(
            "t1",
            "command",
            "",
            serde_json::json!({"command": "echo hi"}),
        );
        let (res, _) = a.dispatch(t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
    }

    fn state_with_cap(cap: &str) -> State {
        serde_json::from_value(serde_json::json!({
            "hub_url": "http://hub.invalid",
            "worker_id": "w1",
            "worker_secret": "s1",
            "max_exec_mode": cap,
        }))
        .expect("state")
    }

    async fn agent_with_hub_mode(
        runner: Arc<dyn Runner>,
        state: State,
        state_dir: &str,
        exec_mode: &str,
    ) -> Agent {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/worker/heartbeat"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "target_worker_version": "v1.0.0",
                    "exec_mode": exec_mode,
                    "allowed_release_domains": []
                })),
            )
            .mount(&server)
            .await;
        let client = Client::new(crate::hubclient::Options {
            base_url: server.uri(),
            worker_id: state.worker_id.clone(),
            worker_secret: state.worker_secret.clone(),
            allow_insecure: true,
            ca_cert_path: None,
        })
        .expect("client");
        let (_tx, rx) = watch::channel(());
        let mut agent = Agent::new(Arc::new(client), state, state_dir, rx);
        agent.runner = runner;
        agent.heartbeat().await;
        agent
    }

    async fn mount_heartbeat(server: &wiremock::MockServer, exec_mode: &str, domains: &[&str]) {
        server.reset().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/worker/heartbeat"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "target_worker_version": "v1.0.0",
                    "exec_mode": exec_mode,
                    "allowed_release_domains": domains,
                })),
            )
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn heartbeat_reports_the_local_max_exec_mode_limit() {
        let dir = config::testutil::temp_dir("report-cap");
        let state_dir = dir.to_str().unwrap();
        let server = wiremock::MockServer::start().await;
        mount_heartbeat(&server, "unrestricted", &[]).await;
        let state = state_with_cap("whitelist");
        let client = Client::new(crate::hubclient::Options {
            base_url: server.uri(),
            worker_id: state.worker_id.clone(),
            worker_secret: state.worker_secret.clone(),
            allow_insecure: true,
            ca_cert_path: None,
        })
        .expect("client");
        let (_tx, rx) = watch::channel(());
        let mut agent = Agent::new(Arc::new(client), state, state_dir, rx);
        agent.runner = Arc::new(FakeRunner::new(exec(0)));

        agent.heartbeat().await;

        let requests = server.received_requests().await.unwrap_or_default();
        assert_eq!(requests.len(), 1, "one heartbeat expected");
        let body: Value = serde_json::from_slice(&requests[0].body).expect("heartbeat json");
        assert_eq!(
            body["max_exec_mode"], "whitelist",
            "the heartbeat must report the local ceiling from worker.json"
        );
    }

    #[tokio::test]
    async fn local_whitelist_cap_refuses_command_and_custom_even_when_hub_is_unrestricted() {
        let dir = config::testutil::temp_dir("cap-whitelist");
        let state_dir = dir.to_str().unwrap();

        let runner = Arc::new(FakeRunner::new(exec(0)));
        let a = agent_with_hub_mode(
            runner.clone(),
            state_with_cap("whitelist"),
            state_dir,
            "unrestricted",
        )
        .await;
        let t = task(
            "t1",
            "command",
            "",
            serde_json::json!({"command": "echo hi"}),
        );
        let res = a.run_command(&t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
        assert!(
            res.error.contains("whitelist"),
            "error must name the cap: {}",
            res.error
        );
        assert!(
            res.error.contains("set-max-exec-mode"),
            "error must give the command to raise the cap: {}",
            res.error
        );

        let runner = Arc::new(FakeRunner::new(exec(0)));
        let a = agent_with_hub_mode(
            runner.clone(),
            state_with_cap("whitelist"),
            state_dir,
            "unrestricted",
        )
        .await;
        let t = custom_task(vec![vec!["systemctl", "restart", "nginx"]]);
        let res = a.run_action(&t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
        assert!(
            res.error.contains("whitelist"),
            "error must name the cap: {}",
            res.error
        );
        assert!(
            res.error.contains("set-max-exec-mode"),
            "error must give the command to raise the cap: {}",
            res.error
        );
    }

    #[tokio::test]
    async fn local_custom_cap_allows_custom_but_refuses_free_command() {
        let dir = config::testutil::temp_dir("cap-custom");
        let state_dir = dir.to_str().unwrap();

        let runner = Arc::new(FakeRunner::new(exec(0)));
        let a = agent_with_hub_mode(
            runner.clone(),
            state_with_cap("custom"),
            state_dir,
            "unrestricted",
        )
        .await;
        let res = a
            .run_action(&custom_task(vec![vec!["systemctl", "restart", "nginx"]]))
            .await;
        assert_eq!(res.status, "succeeded");
        assert!(runner.argv().is_some(), "custom command should run");

        let runner = Arc::new(FakeRunner::new(exec(0)));
        let a = agent_with_hub_mode(
            runner.clone(),
            state_with_cap("custom"),
            state_dir,
            "unrestricted",
        )
        .await;
        let t = task(
            "t1",
            "command",
            "",
            serde_json::json!({"command": "echo hi"}),
        );
        let res = a.run_command(&t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
        assert!(res.error.contains("custom"), "{}", res.error);
        assert!(res.error.contains("set-max-exec-mode"), "{}", res.error);
    }

    #[tokio::test]
    async fn hub_whitelist_refuses_everything_even_with_unrestricted_cap() {
        let dir = config::testutil::temp_dir("cap-unrestricted");
        let state_dir = dir.to_str().unwrap();

        let runner = Arc::new(FakeRunner::new(exec(0)));
        let a = agent_with_hub_mode(
            runner.clone(),
            state_with_cap("unrestricted"),
            state_dir,
            "whitelist",
        )
        .await;
        let t = task(
            "t1",
            "command",
            "",
            serde_json::json!({"command": "echo hi"}),
        );
        let res = a.run_command(&t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
        assert_eq!(
            res.error,
            "worker refused free command: unrestricted mode not enabled"
        );

        let runner = Arc::new(FakeRunner::new(exec(0)));
        let a = agent_with_hub_mode(
            runner.clone(),
            state_with_cap("unrestricted"),
            state_dir,
            "whitelist",
        )
        .await;
        let res = a
            .run_action(&custom_task(vec![vec!["systemctl", "restart", "nginx"]]))
            .await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
        assert_eq!(
            res.error,
            "worker refused custom command: custom mode not enabled"
        );
    }

    #[tokio::test]
    async fn existing_worker_without_cap_adopts_first_known_mode_once() {
        let dir = config::testutil::temp_dir("adopt-cap");
        let state_dir = dir.to_str().unwrap().to_string();
        let path = config::state_path(&state_dir);
        let initial = State {
            hub_url: "http://hub.invalid".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            binary_path: "/srv/huginn".into(),
            allow_insecure_transport: true,
            ca_cert_path: Some("/etc/huginn/ca.pem".into()),
            ..Default::default()
        };
        config::save(&path, &initial).expect("save initial");
        let before: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(before.get("max_exec_mode").is_none());

        let server = wiremock::MockServer::start().await;
        mount_heartbeat(&server, "custom", &["extra.example.com"]).await;
        let client = Client::new(crate::hubclient::Options {
            base_url: server.uri(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allow_insecure: true,
            ca_cert_path: None,
        })
        .expect("client");
        let (_tx, rx) = watch::channel(());
        let a = Agent::new(Arc::new(client), initial, &state_dir, rx);
        assert_eq!(
            a.get_exec_mode().await,
            ExecMode::Whitelist,
            "an unfixed cap applies whitelist"
        );

        a.heartbeat().await;
        assert_eq!(a.get_exec_mode().await, ExecMode::Custom);
        let after_first: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut expected = before;
        expected["max_exec_mode"] = serde_json::json!("custom");
        assert_eq!(after_first, expected, "only max_exec_mode is added");
        assert!(after_first.get("allowed_release_domains").is_none());
        let first_bytes = std::fs::read(&path).unwrap();

        mount_heartbeat(&server, "unrestricted", &["other.example.com"]).await;
        a.heartbeat().await;
        assert_eq!(
            a.get_exec_mode().await,
            ExecMode::Custom,
            "hub cannot raise the fixed cap"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            first_bytes,
            "state file must not change again"
        );
    }

    #[tokio::test]
    async fn heartbeat_skips_cap_adoption_while_state_lock_is_held() {
        let dir = config::testutil::temp_dir("cap-lock-busy");
        let state_dir = dir.to_str().unwrap().to_string();
        let path = config::state_path(&state_dir);
        let initial = State {
            hub_url: "http://hub.invalid".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            ..Default::default()
        };
        config::save(&path, &initial).expect("save initial");
        let before = std::fs::read(&path).unwrap();

        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("worker.json.lock"))
            .expect("open lock file");
        lock_file.lock().expect("hold the lock");

        let server = wiremock::MockServer::start().await;
        mount_heartbeat(&server, "unrestricted", &[]).await;
        let client = Client::new(crate::hubclient::Options {
            base_url: server.uri(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allow_insecure: true,
            ca_cert_path: None,
        })
        .expect("client");
        let (_tx, rx) = watch::channel(());
        let a = Agent::new(Arc::new(client), initial, &state_dir, rx);

        a.heartbeat().await;
        assert_eq!(
            a.get_exec_mode().await,
            ExecMode::Whitelist,
            "a busy lock must not adopt the hub mode"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "a busy lock must not rewrite the state file"
        );

        lock_file.unlock().expect("release the lock");
        drop(lock_file);

        a.heartbeat().await;
        assert_eq!(a.get_exec_mode().await, ExecMode::Unrestricted);
        let after: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(after["max_exec_mode"], serde_json::json!("unrestricted"));
    }

    #[tokio::test]
    async fn failed_cap_write_keeps_cap_in_memory_and_retries_same_value() {
        let dir = config::testutil::temp_dir("cap-write-fail");
        let state_dir = dir.to_str().unwrap().to_string();
        let state_path = config::state_path(&state_dir);
        let initial = State {
            hub_url: "http://hub.invalid".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            ..Default::default()
        };
        config::save(&state_path, &initial).expect("save initial");
        let before_bytes = std::fs::read(&state_path).unwrap();
        let tmp = std::path::PathBuf::from(format!("{}.tmp", state_path.display()));
        std::fs::create_dir(&tmp).expect("block the temp file path");

        let server = wiremock::MockServer::start().await;
        mount_heartbeat(&server, "custom", &[]).await;
        let client = Client::new(crate::hubclient::Options {
            base_url: server.uri(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allow_insecure: true,
            ca_cert_path: None,
        })
        .expect("client");
        let (_tx, rx) = watch::channel(());
        let a = Agent::new(Arc::new(client), initial, &state_dir, rx);

        a.heartbeat().await;
        assert_eq!(
            a.get_exec_mode().await,
            ExecMode::Custom,
            "cap must stay in memory when the write fails"
        );
        assert_eq!(
            std::fs::read(&state_path).unwrap(),
            before_bytes,
            "the state file is untouched on write failure"
        );

        std::fs::remove_dir(&tmp).unwrap();
        mount_heartbeat(&server, "unrestricted", &[]).await;
        a.heartbeat().await;
        assert_eq!(
            a.get_exec_mode().await,
            ExecMode::Custom,
            "the retry keeps the same cap"
        );
        let after: Value = serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(
            after["max_exec_mode"],
            serde_json::json!("custom"),
            "the same adopted value is persisted on retry"
        );
    }

    #[tokio::test]
    async fn heartbeat_reloads_cap_from_file_before_adopting_unrestricted() {
        let dir = config::testutil::temp_dir("cap-file-changed");
        let state_dir = dir.to_str().unwrap().to_string();
        let path = config::state_path(&state_dir);
        let initial = State {
            hub_url: "http://hub.invalid".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            ..Default::default()
        };
        config::save(&path, &initial).expect("save initial");

        let server = wiremock::MockServer::start().await;
        mount_heartbeat(&server, "unrestricted", &[]).await;
        let client = Client::new(crate::hubclient::Options {
            base_url: server.uri(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allow_insecure: true,
            ca_cert_path: None,
        })
        .expect("client");
        let (_tx, rx) = watch::channel(());
        let runner = Arc::new(FakeRunner::new(exec(0)));
        let mut a = Agent::new(Arc::new(client), initial.clone(), &state_dir, rx);
        a.runner = runner.clone();

        let mut operator_state = initial;
        operator_state.max_exec_mode = Some(ExecMode::Whitelist);
        config::save(&path, &operator_state).expect("operator sets whitelist");
        let before = std::fs::read(&path).unwrap();

        a.heartbeat().await;
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "heartbeat must not rewrite the operator's cap"
        );
        assert_eq!(a.get_exec_mode().await, ExecMode::Whitelist);
        let res = a
            .run_command(&task(
                "t1",
                "command",
                "",
                serde_json::json!({"command": "echo hi"}),
            ))
            .await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
    }

    #[tokio::test]
    async fn failed_cap_write_then_operator_sets_custom_is_adopted_without_rewrite() {
        let dir = config::testutil::temp_dir("cap-write-fail-reload");
        let state_dir = dir.to_str().unwrap().to_string();
        let state_path = config::state_path(&state_dir);
        let initial = State {
            hub_url: "http://hub.invalid".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            ..Default::default()
        };
        config::save(&state_path, &initial).expect("save initial");
        let tmp = std::path::PathBuf::from(format!("{}.tmp", state_path.display()));
        std::fs::create_dir(&tmp).expect("block the temp file path");

        let server = wiremock::MockServer::start().await;
        mount_heartbeat(&server, "unrestricted", &[]).await;
        let client = Client::new(crate::hubclient::Options {
            base_url: server.uri(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allow_insecure: true,
            ca_cert_path: None,
        })
        .expect("client");
        let (_tx, rx) = watch::channel(());
        let a = Agent::new(Arc::new(client), initial.clone(), &state_dir, rx);

        a.heartbeat().await;
        assert_eq!(a.get_exec_mode().await, ExecMode::Unrestricted);
        std::fs::remove_dir(&tmp).unwrap();

        let mut operator_state = initial;
        operator_state.max_exec_mode = Some(ExecMode::Custom);
        config::save(&state_path, &operator_state).expect("operator sets custom");
        let before = std::fs::read(&state_path).unwrap();

        a.heartbeat().await;
        assert_eq!(a.get_exec_mode().await, ExecMode::Custom);
        assert_eq!(
            std::fs::read(&state_path).unwrap(),
            before,
            "heartbeat must not rewrite the operator's custom cap"
        );
    }

    #[tokio::test]
    async fn unknown_or_empty_received_mode_counts_as_whitelist() {
        let dir = config::testutil::temp_dir("received-unknown");
        let state_dir = dir.to_str().unwrap();
        for raw in ["", "bogus"] {
            let runner = Arc::new(FakeRunner::new(exec(0)));
            let a = agent_with_hub_mode(
                runner.clone(),
                state_with_cap("unrestricted"),
                state_dir,
                raw,
            )
            .await;
            assert_eq!(a.get_exec_mode().await, ExecMode::Whitelist, "raw={raw:?}");
            let t = task(
                "t1",
                "command",
                "",
                serde_json::json!({"command": "echo hi"}),
            );
            let res = a.run_command(&t).await;
            assert_eq!(res.status, "failed");
            assert!(runner.argv().is_none(), "runner must not be invoked");
            assert_eq!(
                res.error,
                "worker refused free command: unrestricted mode not enabled"
            );
        }
    }

    #[tokio::test]
    async fn unreadable_local_max_exec_mode_uses_whitelist_and_is_not_replaced_by_hub() {
        let dir = config::testutil::temp_dir("local-invalid");
        let state_dir = dir.to_str().unwrap();
        let runner = Arc::new(FakeRunner::new(exec(0)));
        let a = agent_with_hub_mode(
            runner.clone(),
            state_with_cap("bogus"),
            state_dir,
            "unrestricted",
        )
        .await;
        assert_eq!(a.get_exec_mode().await, ExecMode::Whitelist);
        let t = task(
            "t1",
            "command",
            "",
            serde_json::json!({"command": "echo hi"}),
        );
        let res = a.run_command(&t).await;
        assert_eq!(res.status, "failed");
        assert!(runner.argv().is_none(), "runner must not be invoked");
        assert!(res.error.contains("whitelist"), "{}", res.error);
    }

    #[tokio::test]
    async fn hub_release_domain_list_replaces_defaults_when_non_empty() {
        let dir = config::testutil::temp_dir("domains-replace");
        let state_dir = dir.to_str().unwrap();
        let server = wiremock::MockServer::start().await;
        let defaults = vec![
            "github.com".to_string(),
            "objects.githubusercontent.com".to_string(),
        ];
        let cases: Vec<(Vec<&str>, Vec<String>)> = vec![
            (
                vec!["objects.githubusercontent.com"],
                vec!["objects.githubusercontent.com".to_string()],
            ),
            (vec![], defaults.clone()),
            (vec!["localhost"], defaults),
        ];
        for (sent, expected) in cases {
            mount_heartbeat(&server, "whitelist", &sent).await;
            let initial = State {
                hub_url: "http://hub.invalid".into(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                ..Default::default()
            };
            let client = Client::new(crate::hubclient::Options {
                base_url: server.uri(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                allow_insecure: true,
                ca_cert_path: None,
            })
            .expect("client");
            let (_tx, rx) = watch::channel(());
            let a = Agent::new(Arc::new(client), initial, state_dir, rx);
            a.heartbeat().await;
            let got = a
                .state
                .lock()
                .await
                .allowed_release_domains
                .clone()
                .expect("domains must be set");
            assert_eq!(got, expected, "hub sent {sent:?}");
        }
    }

    #[tokio::test]
    async fn result_carries_the_task_attempt_and_omits_it_for_old_hubs() {
        for attempt in [Some(7), None] {
            let server = wiremock::MockServer::start().await;
            let mut task_json = serde_json::json!({
                "id": "t1",
                "type": "action",
                "action_name": "status",
                "payload": {}
            });
            if let Some(n) = attempt {
                task_json["attempt"] = serde_json::json!(n);
            }
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/api/worker/tasks/next"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(task_json))
                .mount(&server)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/api/worker/tasks/t1/result"))
                .respond_with(wiremock::ResponseTemplate::new(200))
                .mount(&server)
                .await;
            let client = Client::new(crate::hubclient::Options {
                base_url: server.uri(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                allow_insecure: true,
                ca_cert_path: None,
            })
            .expect("client");
            let (_tx, rx) = watch::channel(());
            let mut agent = Agent::new(Arc::new(client), State::default(), "", rx);
            agent.runner = Arc::new(FakeRunner::new(exec(0)));
            let (did_work, _) = agent.poll_once().await;
            assert!(did_work);
            let requests = server.received_requests().await.expect("requests");
            let result = requests
                .iter()
                .find(|r| r.url.path() == "/api/worker/tasks/t1/result")
                .expect("result request");
            let body: Value = serde_json::from_slice(&result.body).expect("body");
            assert_eq!(
                body.get("attempt").and_then(Value::as_i64),
                attempt.map(i64::from),
                "attempt must be echoed as received: {body}"
            );
            if attempt.is_none() {
                assert!(body.get("attempt").is_none(), "{body}");
            }
        }
    }

    #[tokio::test]
    async fn dispatch_unknown_type_fails() {
        let (a, _guard) = test_agent(Arc::new(FakeRunner::new(exec(0))) as Arc<dyn Runner>);
        let (res, _) = a
            .dispatch(task("t", "mystery", "", serde_json::json!({})))
            .await;
        assert_eq!(res.status, "failed");
    }

    #[tokio::test]
    async fn is_safe_release_domain_rules() {
        assert!(is_safe_release_domain("github.com"));
        assert!(!is_safe_release_domain("localhost"));
        assert!(!is_safe_release_domain("box.local"));
        assert!(!is_safe_release_domain("svc.internal"));
        assert!(!is_safe_release_domain("169.254.169.254"));
        assert!(!is_safe_release_domain("127.0.0.1"));
        assert!(!is_safe_release_domain(""));
        assert!(!is_safe_release_domain("a/b"));
        // H-3: the old string denylist let all of these through.
        assert!(!is_safe_release_domain("10.0.5.20"), "RFC1918");
        assert!(!is_safe_release_domain("172.16.1.1"), "RFC1918");
        assert!(!is_safe_release_domain("192.168.1.1"), "RFC1918");
        assert!(!is_safe_release_domain("100.64.0.1"), "CGNAT/VPN");
        assert!(!is_safe_release_domain("fe80::1"), "IPv6 link-local");
        assert!(!is_safe_release_domain("fd12::1"), "IPv6 ULA");
        assert!(!is_safe_release_domain("::1"));
        assert!(!is_safe_release_domain("[::1]"), "bracketed IPv6 bypass");
        assert!(!is_safe_release_domain("0.0.0.0"));
        assert!(!is_safe_release_domain("255.255.255.255"));
        assert!(!is_safe_release_domain("single"), "no-dot host");
        // A public FQDN with a real public IP still passes.
        assert!(is_safe_release_domain("objects.githubusercontent.com"));
    }
}
