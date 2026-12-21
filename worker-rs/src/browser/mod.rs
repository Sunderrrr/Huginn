//! Browser automation: management of the Obscura headless-browser process,
//! a minimal CDP (Chrome DevTools Protocol) client, and the `browser` /
//! `browser_install` task handlers. Linux only — this module is compiled
//! `#[cfg(target_os = "linux")]` (see main.rs); every other OS answers
//! "browser not supported on this OS" in the dispatcher.
//!
//! # Architecture
//!
//! ```text
//! run_browser_task
//!   ├─ ensure Obscura is installed (<root>/<version>/obscura)
//!   ├─ spawn one transient systemd unit `huginn-obscura-<task-id>`:
//!   │    `obscura serve --host <random 127.64.0.0/10 address> --port
//!   │     <ephemeral> --workers 1 --max-connections 4` (DynamicUser, no
//!   │     capabilities, strict filesystem/network sandbox, MemoryMax,
//!   │     token in a 0600 EnvironmentFile removed after launch)
//!   ├─ CDP WebSocket → ws://<task-address>:<port>/devtools/browser
//!   │     (worker also binds its source to the task address)
//!   ├─ Target.createTarget → attachToTarget → Page.enable
//!   ├─ steps: navigate/click/type/eval/screenshot/get_text/get_html/wait_for
//!   ├─ Target.closeTarget
//!   └─ systemctl stop of the unit (seen on success, error, timeout and Drop)
//!
//! run_browser_install_task (admin-triggered, hub-pinned coordinates)
//!   ├─ payload: {"version": "v0.2.4", "sha256": {"amd64": "…", "arm64": "…"}}
//!   ├─ glibc ≥ 2.35 check (clear error on musl/Alpine or older glibc)
//!   ├─ allowlisted download from github.com Obscura releases
//!   ├─ SHA-256 verified against the hub-pinned value
//!   ├─ strict extraction (only `obscura` + `obscura-worker`, no links,
//!   │   no traversal) into a staging dir, LICENSE + notices written
//!   ├─ smoke test `obscura --version`, then atomic-ish rename into place
//!   └─ failure leaves nothing behind (staging removed)
//! ```
//!
//! # Security invariants
//!
//! - Obscura is spawned with pure argv — never a shell. The port and the
//!   memory cap are the only interpolation points and are worker-generated.
//! - The CDP bearer token is random (32 bytes from `/dev/urandom`, 64 hex
//!   chars) and NEVER appears in argv, `--setenv`, a log line, error message,
//!   or Debug output (`ObscuraProcess` implements Debug by hand, redacting it).
//! - The engine runs in a transient systemd unit as a dynamic user with no
//!   capabilities, private `/tmp`/devices/proc and `ProtectSystem=strict`; the
//!   worker state is inaccessible and only the installed version directory is
//!   bind-mounted read-only. Without systemd/systemd-run/cgroup v2 the task
//!   fails — there is no direct-spawn fallback.
//! - Network access is filtered by systemd (`IPAddressAllow`/`IPAddressDeny`):
//!   the task's own random loopback address and DNS resolvers are allowed,
//!   private/loopback/metadata ranges are denied by default.
//! - The unit is stopped on completion, on step failure, on global timeout,
//!   and on drop — a panic mid-task still tears it down from a detached
//!   thread (`systemctl stop`). No orphan browser process survives a task.
//! - Step payloads are re-validated here even though the hub already checked
//!   them: URL scheme/length, script size, selector size, typed-text size,
//!   step count and global timeout. A hostile hub must not be able to
//!   smuggle a step field past the worker.
//! - The install path only ever downloads from GitHub release hosts
//!   (SSRF-allowlisted, redirect hops validated) with the SHA-256 pinned by
//!   the hub; a mismatch installs nothing.

mod cdp;
mod install;
mod process;
mod steps;

pub use cdp::CdpClient;
pub use install::{run_browser_install_task, uninstall_cleanup};
pub use process::{cleanup_stale_units, spawn_obscura, ObscuraProcess, ObscuraSpawn};
pub use steps::parse_steps;

use steps::{BrowserStep, ScreenshotFormat};

use std::path::{Path, PathBuf};

use crate::hubclient::{Task, TaskResult};

// ---------------------------------------------------------------------------
// Limits (mirrored by the hub's create path; enforced again here)
// ---------------------------------------------------------------------------

/// Maximum number of steps per task.
pub const MAX_STEPS: usize = 50;
/// Maximum size of one `eval` script.
pub const MAX_STEP_JS: usize = 64 * 1024;
/// Maximum length of one CSS selector.
pub const MAX_SELECTOR: usize = 512;
/// Maximum size of the text a `type` step may insert.
pub const MAX_TYPE_TEXT: usize = 10 * 1024;
/// Maximum length of a `navigate` URL (and http(s) only).
pub const MAX_URL_CHARS: usize = 2048;
/// Hard cap on the whole-task timeout.
pub const MAX_TIMEOUT_SECONDS: u64 = 300;
/// Default whole-task timeout when the payload omits one.
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 120;
/// A screenshot's base64 payload must stay under this, else the step fails.
pub const MAX_SCREENSHOT_B64: usize = 900 * 1024;
/// A PDF's base64 payload must stay under this (smaller than the screenshot
/// cap: the whole task stdout is itself capped at 1 MiB).
pub const MAX_PDF_B64: usize = 768 * 1024;
/// Default JPEG quality for screenshots.
pub const DEFAULT_JPEG_QUALITY: u8 = 80;
/// Default (and maximum) `wait_for` step timeout in milliseconds.
pub const MAX_WAIT_FOR_MS: u64 = 60_000;

/// Default Obscura install root: `<root>/<version>/obscura`. Overridable via
/// the `HUGINN_OBSCURA_DIR` environment variable (tests/dev).
pub const OBSCURA_INSTALL_ROOT: &str = "/opt/huginn/obscura";

/// Poll interval for `wait_for_selector` and the port-readiness loop.
pub(crate) const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
/// Per-step stdout contribution cap (a `get_html` can be huge).
pub(crate) const MAX_STEP_OUTPUT: usize = 128 * 1024;
/// Whole-task stdout cap (matches `exec::DEFAULT_MAX_OUTPUT_BYTES`).
pub(crate) const MAX_STDOUT: usize = 1 << 20;

// ---------------------------------------------------------------------------
// Obscura install discovery
// ---------------------------------------------------------------------------

/// Ordering key for an installed version directory. Real semver versions
/// (prereleases included) rank above names that [`install::version_gate`]
/// accepts but `semver` rejects, so every installable name stays discoverable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedVersion {
    Semver(semver::Version),
    NonSemver(String),
}

impl Ord for ParsedVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Semver(a), Self::Semver(b)) => a.cmp(b),
            (Self::Semver(_), Self::NonSemver(_)) => std::cmp::Ordering::Greater,
            (Self::NonSemver(_), Self::Semver(_)) => std::cmp::Ordering::Less,
            (Self::NonSemver(a), Self::NonSemver(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for ParsedVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse an installed version directory name using the install naming rule
/// and semver ordering. Short numeric tags accepted by `version_gate` (`v1`,
/// `v0.2`) are completed to semver (`1.0.0`, `0.2.0`); any other accepted name
/// is still returned as [`ParsedVersion::NonSemver`] so it is discovered.
/// Non-version directories are skipped by the caller.
pub(crate) fn parse_version(name: &str) -> Option<ParsedVersion> {
    install::version_gate(name).ok()?;
    let raw = name.strip_prefix('v')?;
    if let Ok(version) = semver::Version::parse(raw) {
        return Some(ParsedVersion::Semver(version));
    }
    let parts: Vec<&str> = raw.split('.').collect();
    if (1..=2).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        let mut padded = raw.to_owned();
        for _ in parts.len()..3 {
            padded.push_str(".0");
        }
        if let Ok(version) = semver::Version::parse(&padded) {
            return Some(ParsedVersion::Semver(version));
        }
    }
    Some(ParsedVersion::NonSemver(name.to_owned()))
}

/// The newest `<root>/<version>/obscura` binary under one install root.
pub(crate) fn newest_binary(root: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    let mut best: Option<(ParsedVersion, PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(version) = parse_version(name) else {
            continue;
        };
        let bin = entry.path().join("obscura");
        if !bin.is_file() {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(best_version, _)| &version > best_version)
        {
            best = Some((version, bin));
        }
    }
    best.map(|(_, bin)| bin)
}

/// Install roots to search, in order: `$HUGINN_OBSCURA_DIR` when set, else
/// [`OBSCURA_INSTALL_ROOT`] and `<state_dir>/obscura` (a state-local install
/// for non-root workers and dev setups).
pub(crate) fn install_roots(state_dir: &str) -> Vec<PathBuf> {
    if let Ok(root) = std::env::var("HUGINN_OBSCURA_DIR") {
        if !root.is_empty() {
            return vec![PathBuf::from(root)];
        }
    }
    let mut roots = vec![PathBuf::from(OBSCURA_INSTALL_ROOT)];
    if !state_dir.is_empty() {
        let local = Path::new(state_dir).join("obscura");
        if !roots.contains(&local) {
            roots.push(local);
        }
    }
    roots
}

/// The version of the newest installed Obscura engine, or `None` when no
/// engine is installed. Reported in the heartbeat so the hub (and the
/// dashboard) can show the engine state of a node instead of leaving the
/// operator to guess whether "Run" will work.
pub fn installed_version(state_dir: &str) -> Option<String> {
    for root in install_roots(state_dir) {
        if let Some(bin) = newest_binary(&root) {
            let version = bin
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(|s| s.to_string());
            if version.is_some() {
                return version;
            }
        }
    }
    None
}

/// Resolve the Obscura binary to run — the `ensure_obscura_installed` gate:
/// search [`install_roots`] for the newest `<root>/<version>/obscura`. The
/// error names every root searched so an operator sees exactly what is
/// missing. `state_dir` widens the search (a state-local install for
/// non-root workers); production installs live under
/// [`OBSCURA_INSTALL_ROOT`].
pub fn ensure_obscura_installed(state_dir: &str) -> Result<PathBuf, String> {
    let roots = install_roots(state_dir);
    for root in &roots {
        if let Some(bin) = newest_binary(root) {
            return Ok(bin);
        }
    }
    let searched: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();
    Err(format!(
        "obscura is not installed (searched for <root>/<version>/obscura in: {}); \
         trigger a browser_install task or install it under {}/<version>/",
        searched.join(", "),
        OBSCURA_INSTALL_ROOT
    ))
}

/// Character-count truncation (UTF-8 boundary safe), with a marker.
pub(crate) fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut cut = String::new();
    for c in text.chars().take(max) {
        cut.push(c);
    }
    cut.push_str("...");
    cut
}

// ---------------------------------------------------------------------------
// The browser task handler
// ---------------------------------------------------------------------------

/// Run one `browser` task end to end. `state_dir` widens the Obscura install
/// search (a state-local `<state_dir>/obscura/<version>/obscura` is accepted
/// for non-root workers) and supplies the root-only
/// `browser_allow_private_network` setting. The transient unit is stopped on
/// every path — success, step failure, validation failure, timeout, panic or
/// cancellation (Drop is the backstop).
pub async fn run_browser_task(task: &Task, state_dir: &str) -> TaskResult {
    run_browser_task_with_host(task, state_dir, None).await
}

/// [`run_browser_task`] with an injected host environment (tests only).
#[cfg(test)]
pub(crate) async fn run_browser_task_in(
    task: &Task,
    state_dir: &str,
    host: &process::HostEnvironment,
) -> TaskResult {
    run_browser_task_with_host(task, state_dir, Some(host)).await
}

async fn run_browser_task_with_host(
    task: &Task,
    state_dir: &str,
    host: Option<&process::HostEnvironment>,
) -> TaskResult {
    let (steps, timeout) = match parse_steps(&task.payload) {
        Ok(parsed) => parsed,
        Err(e) => return failed(&e),
    };
    let allow_private_network = crate::config::load(&crate::config::state_path(state_dir))
        .map(|state| state.browser_allow_private_network)
        .unwrap_or(false);
    let spawn = ObscuraSpawn {
        allow_private_network,
        timeout,
        task_id: task.id.clone(),
        ..ObscuraSpawn::default()
    };
    // Startup and steps share one deadline: the whole task never outlives
    // its declared timeout. Stopping the unit keeps its own short timeout.
    let deadline = tokio::time::Instant::now() + timeout;
    let timeout_result = || {
        let message = format!("browser task exceeded its {}s timeout", timeout.as_secs());
        TaskResult {
            status: "timeout".into(),
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: message,
            attempt: None,
        }
    };
    let launched = async {
        match host {
            Some(host) => process::spawn_obscura_in(spawn, state_dir, host).await,
            None => spawn_obscura(spawn, state_dir).await,
        }
    };
    let obscura = match tokio::time::timeout_at(deadline, launched).await {
        Ok(Ok(obscura)) => obscura,
        Ok(Err(e)) => return failed(&e),
        Err(_) => return timeout_result(),
    };

    let mut stdout = String::new();
    let run = execute_steps(&obscura, &steps, &mut stdout);
    let (status, exit_code, mut error) = match tokio::time::timeout_at(deadline, run).await {
        Ok(Ok(())) => ("succeeded".to_owned(), Some(0), None),
        Ok(Err(e)) => ("failed".to_owned(), None, Some(e)),
        Err(_elapsed) => (
            "timeout".to_owned(),
            None,
            Some(format!(
                "browser task exceeded its {}s timeout",
                timeout.as_secs()
            )),
        ),
    };

    // Read the unit state BEFORE stopping it, and say why the engine is
    // unavailable when the CDP connection itself failed.
    if error
        .as_deref()
        .is_some_and(|message| message.contains("cdp connect"))
    {
        let show = process::unit_exit_state(&obscura.unit_full).await;
        let diagnostic = process::engine_stopped_message(show.as_deref());
        if let Some(message) = error.as_mut() {
            message.push_str("; ");
            message.push_str(&diagnostic);
        }
    }

    // The unit is stopped here on every path — result, error, timeout,
    // panic/cancellation (Drop backstop) — never outliving the task.
    obscura.kill().await;

    TaskResult {
        status,
        exit_code,
        stdout,
        stderr: String::new(),
        error: error.unwrap_or_default(),
        attempt: None,
    }
}

/// A failed task result with a reason and no output.
pub(crate) fn failed(reason: &str) -> TaskResult {
    TaskResult {
        status: "failed".into(),
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: reason.to_owned(),
        attempt: None,
    }
}

/// Drive the CDP session through the steps, appending one output line per
/// step to `stdout` (screenshots as `data:image/...;base64,...` tags).
/// Typed text is NEVER echoed — a `type` step can carry a password.
async fn execute_steps(
    obscura: &ObscuraProcess,
    steps: &[BrowserStep],
    stdout: &mut String,
) -> Result<(), String> {
    let mut client = CdpClient::connect(&obscura.ws_url(), obscura.token(), obscura.address())
        .await
        .map_err(|e| format!("cdp connect: {e}"))?;
    let result = drive_steps(&mut client, steps, stdout).await;
    client.close_target().await;
    result
}

async fn drive_steps(
    client: &mut CdpClient,
    steps: &[BrowserStep],
    stdout: &mut String,
) -> Result<(), String> {
    client.create_target("about:blank").await?;
    for (idx, step) in steps.iter().enumerate() {
        let position = idx + 1;
        let action = step.action();
        let outcome: Result<Option<String>, String> = match step {
            BrowserStep::Navigate { url } => client.navigate(url).await.map(|_| Some(url.clone())),
            BrowserStep::Click { selector } => client
                .click_selector(selector)
                .await
                .map(|_| Some(selector.clone())),
            // The typed text is never echoed to the output.
            BrowserStep::Type { selector, text } => client
                .type_selector(selector, text)
                .await
                .map(|_| Some(selector.clone())),
            BrowserStep::PressKey { key } => match steps::key_spec(key) {
                Some((normalized, chrome, vk)) => client
                    .press_key(&normalized, &chrome, vk)
                    .await
                    .map(|_| Some(format!("pressed {normalized}"))),
                None => Err("invalid press_key".to_owned()),
            },
            BrowserStep::Hover { selector } => client
                .hover_selector(selector)
                .await
                .map(|_| Some(selector.clone())),
            BrowserStep::Scroll { selector, to } => match (selector, to) {
                (Some(sel), _) => client
                    .scroll_into_view(sel)
                    .await
                    .map(|y| Some(format!("scrolled to {sel} (scrollY {y})"))),
                (None, Some(steps::ScrollTarget::Bottom)) => client
                    .scroll_to(true)
                    .await
                    .map(|y| Some(format!("scrolled to bottom (scrollY {y})"))),
                (None, _) => client
                    .scroll_to(false)
                    .await
                    .map(|y| Some(format!("scrolled to top (scrollY {y})"))),
            },
            BrowserStep::Eval { js } => client.eval(js).await.map(|v| Some(v.to_string())),
            BrowserStep::SetViewport { width, height } => client
                .set_viewport(*width, *height)
                .await
                .map(|_| Some(format!("{width}x{height}"))),
            BrowserStep::Screenshot {
                format,
                quality,
                full_page,
            } => client
                .screenshot(*format, *quality, *full_page)
                .await
                .map(|data| Some(data_uri(*format, &data))),
            BrowserStep::Pdf { options } => {
                client.pdf(options).await.map(|data| Some(pdf_uri(&data)))
            }
            BrowserStep::GetText => client.get_text().await.map(Some),
            BrowserStep::GetHtml => client.get_html().await.map(Some),
            BrowserStep::Title => client.get_title().await.map(Some),
            BrowserStep::WaitFor {
                selector,
                timeout_ms,
            } => client
                .wait_for_selector(selector, std::time::Duration::from_millis(*timeout_ms))
                .await
                .map(|_| Some(selector.clone())),
            BrowserStep::WaitForText { text, timeout_ms } => client
                .wait_for_text(text, std::time::Duration::from_millis(*timeout_ms))
                .await
                .map(|_| Some(text.clone())),
            BrowserStep::GetCookies => client.get_cookies().await.map(Some),
            BrowserStep::SetCookies { cookies } => client
                .set_cookies(cookies)
                .await
                .map(|n| Some(format!("{n} cookie(s) set"))),
        };
        match outcome {
            Ok(detail) => {
                // Captures (screenshot/pdf data URIs) are bounded by their own
                // validated size at the CDP layer; they ride the TOTAL
                // stdout budget, not the per-step text cap — truncating a
                // base64 payload mid-string would corrupt it. Text steps
                // (get_text, get_html, eval) keep the per-step cap.
                let max_detail = if matches!(action, "screenshot" | "pdf") {
                    usize::MAX
                } else {
                    MAX_STEP_OUTPUT
                };
                let line = match detail {
                    Some(text) => truncate_chars(&text, max_detail),
                    None => String::new(),
                };
                push_step_line(stdout, position, action, &line);
            }
            Err(e) => {
                return Err(format!("step {position} ({action}) failed: {e}"));
            }
        }
    }
    Ok(())
}

/// `data:` URI tag for an embedded screenshot.
pub(crate) fn data_uri(format: ScreenshotFormat, base64_data: &str) -> String {
    match format {
        ScreenshotFormat::Jpeg => format!("data:image/jpeg;base64,{base64_data}"),
        ScreenshotFormat::Png => format!("data:image/png;base64,{base64_data}"),
    }
}

/// `data:` URI tag for an exported PDF.
pub(crate) fn pdf_uri(base64_data: &str) -> String {
    format!("data:application/pdf;base64,{base64_data}")
}

/// Append one `step N (action): detail` line, keeping the total stdout under
/// [`MAX_STDOUT`] (the hub truncates too; the worker keeps the submit payload
/// bounded). Multi-line details (get_text, get_html) are escaped to `\n`
/// sequences so every step is exactly ONE line — the format stays
/// deterministic for the dashboard and MCP consumers.
fn push_step_line(stdout: &mut String, position: usize, action: &str, detail: &str) {
    if stdout.len() >= MAX_STDOUT {
        return; // already at the cap
    }
    let single_line = detail.replace('\r', "").replace('\n', "\\n");
    let line = format!("step {position} ({action}): {single_line}\n");
    if stdout.len() + line.len() > MAX_STDOUT {
        stdout.push_str("[...output truncated...]\n");
        return;
    }
    stdout.push_str(&line);
}

/// Serializes env mutation/reads of `HUGINN_OBSCURA_DIR` between the unit
/// tests and the E2E test (cargo runs test fns in parallel). A tokio mutex so
/// the E2E test can hold it across awaits; sync tests use `blocking_lock`.
#[cfg(test)]
pub(crate) static ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod e2e;
