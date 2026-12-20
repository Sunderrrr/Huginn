//! huginn-worker — the fleet worker daemon. Subcommands:
//!
//!     enroll          register this machine with the hub (used by install.sh
//!                     on Linux / install.ps1 on Windows)
//!     run             run the agent loop (systemd ExecStart / SCM service)
//!     install-service write+enable the systemd unit (Linux) or create the
//!                     Windows service (Windows)
//!     healthcheck     exit 0 if this binary is runnable (used by self-update)
//!     version         print the build version
//!     set-max-exec-mode set the local execution-mode ceiling in worker.json
//!     set-browser-allow-private-network
//!                     toggle browser private-network access in worker.json
//!     set-hub-ca      set the hub CA certificate path in worker.json
//!     set-allow-downgrade-to
//!                     allow one exact older version update, or --clear
//!
//! Rust port of the Go worker; identical CLI, wire protocol, and state file
//! on Linux and Windows.

mod agent;
#[cfg(target_os = "linux")]
mod browser;
mod config;
mod exec;
mod hubclient;
mod service;
mod system_info;
mod update;
mod whitelist;

use config::{ExecMode, State};
use hubclient::{Client, EnrollRequest, Options};
use std::io::Write;
use std::sync::Arc;
use tokio::sync::watch;

const USAGE: &str = "usage: huginn-worker <enroll|run|install-service|healthcheck|version|set-max-exec-mode|set-browser-allow-private-network|set-hub-ca|set-allow-downgrade-to> [--state-dir DIR]\n       huginn-worker enroll [--max-exec-mode whitelist|custom|unrestricted] [--state-dir DIR]\n       huginn-worker set-max-exec-mode <whitelist|custom|unrestricted> [--state-dir DIR]\n       huginn-worker set-browser-allow-private-network <true|false> [--state-dir DIR]\n       huginn-worker set-hub-ca <path> [--state-dir DIR]\n       huginn-worker set-allow-downgrade-to <version> [--state-dir DIR]\n       huginn-worker set-allow-downgrade-to --clear [--state-dir DIR]";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage_and_exit();
    }
    let mut state_dir = config::DEFAULT_STATE_DIR.to_string();
    let rest = parse_state_dir(&args[2..], &mut state_dir);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let code = match args[1].as_str() {
        "enroll" => runtime.block_on(cmd_enroll(&state_dir, &rest)),
        "run" => runtime.block_on(cmd_run(&state_dir)),
        "install-service" => runtime.block_on(cmd_install_service(&state_dir, &rest)),
        "set-max-exec-mode" => cmd_set_max_exec_mode(&state_dir, &rest),
        "set-browser-allow-private-network" => {
            cmd_set_browser_allow_private_network(&state_dir, &rest)
        }
        "set-hub-ca" => cmd_set_hub_ca(&state_dir, &rest),
        "set-allow-downgrade-to" => cmd_set_allow_downgrade_to(&state_dir, &rest),
        "healthcheck" => {
            println!("huginn-worker {} ok", config::VERSION);
            0
        }
        "version" => {
            println!("{}", config::VERSION);
            0
        }
        _ => usage_and_exit(),
    };
    std::process::exit(code);
}

fn usage_and_exit() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

/// Extracts a --state-dir flag from args, returning the remainder.
fn parse_state_dir(args: &[String], dir: &mut String) -> Vec<String> {
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--state-dir" && i + 1 < args.len() {
            *dir = args[i + 1].clone();
            i += 2;
            continue;
        }
        rest.push(args[i].clone());
        i += 1;
    }
    rest
}

fn machine_hostname() -> String {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("HOSTNAME").ok())
            .unwrap_or_else(|| "localhost".into())
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".into())
    }
}

/// OS reported to the hub in os_info (and used for the enroll arch mapping).
#[cfg(unix)]
fn os_name() -> &'static str {
    "linux"
}
#[cfg(windows)]
fn os_name() -> &'static str {
    "windows"
}

/// Go GOARCH names, which the hub stores as the VM architecture.
/// `std::env::consts::ARCH` is portable: "x86_64"/"aarch64" on both Linux
/// and Windows, mapped to the hub's "amd64"/"arm64".
fn goarch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn parse_exec_mode(raw: &str) -> Result<ExecMode, String> {
    ExecMode::parse(raw).ok_or_else(|| {
        format!("invalid exec mode '{raw}' (expected whitelist, custom or unrestricted)")
    })
}

fn parse_enroll_max_exec_mode(args: &[String]) -> Result<Option<ExecMode>, String> {
    let mut out = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--max-exec-mode" {
            if i + 1 >= args.len() {
                return Err("--max-exec-mode requires a value".to_string());
            }
            out = Some(parse_exec_mode(&args[i + 1])?);
            i += 2;
        } else {
            return Err(format!("unexpected argument: {}", args[i]));
        }
    }
    Ok(out)
}

fn choose_max_exec_mode(cli: Option<ExecMode>, existing: Option<ExecMode>) -> ExecMode {
    cli.or(existing).unwrap_or(ExecMode::Whitelist)
}

async fn cmd_enroll(state_dir: &str, args: &[String]) -> i32 {
    let cli_max_exec_mode = match parse_enroll_max_exec_mode(args) {
        Ok(mode) => mode,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let hub_url = std::env::var("HUB_URL").unwrap_or_default();
    let token = std::env::var("TOKEN").unwrap_or_default();
    if hub_url.is_empty() || token.is_empty() {
        eprintln!("error: HUB_URL and TOKEN environment variables are required");
        return 1;
    }
    let name = std::env::var("NAME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(machine_hostname);
    let allow_insecure = std::env::var("HUGINN_ALLOW_INSECURE").as_deref() == Ok("1");
    let install_browser = std::env::var("WITH_BROWSER").as_deref() == Ok("1");
    // install.sh fetches the hub's self-signed root to a known path and
    // exports HUB_CA_CERT; honour it (and the explicit env) so a hub
    // reached via its IP/localhost enrols without HUGINN_ALLOW_INSECURE.
    let ca_cert_path = std::env::var("HUGINN_CA_CERT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HUB_CA_CERT").ok().filter(|s| !s.is_empty()));

    let client = match Client::new(Options {
        base_url: hub_url.clone(),
        allow_insecure,
        ca_cert_path: ca_cert_path.clone(),
        ..Default::default()
    }) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let state_path = config::state_path(state_dir);
    // Held across the enrollment call (bounded by the HTTP timeout): a local
    // setting cannot change in between, and an unwritable state directory is
    // reported before the one-time token is used.
    let state_lock = match config::StateLock::acquire(&state_path) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let hostname = machine_hostname();
    let resp = match client
        .enroll(&EnrollRequest {
            token,
            name,
            hostname: hostname.clone(),
            ip_address: crate::hubclient::outbound_ip(&hub_url).unwrap_or_default(),
            arch: goarch().into(),
            os_info: Some(system_info::collect()),
            worker_version: config::VERSION.into(),
            install_browser: Some(install_browser),
        })
        .await
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let base = State {
        hub_url,
        worker_id: resp.worker_id.clone(),
        worker_secret: resp.worker_secret,
        allow_insecure_transport: allow_insecure,
        ca_cert_path: ca_cert_path.clone(),
        ..Default::default()
    };
    let max_exec_mode = match state_lock.save_locked(&state_path, |existing| {
        let existing = existing.unwrap_or_default();
        let max_exec_mode = choose_max_exec_mode(cli_max_exec_mode, existing.max_exec_mode);
        let state = State {
            max_exec_mode: Some(max_exec_mode),
            browser_allow_private_network: existing.browser_allow_private_network,
            allow_downgrade_to: existing.allow_downgrade_to,
            ..base
        };
        Ok((state, max_exec_mode))
    }) {
        Ok(mode) => mode,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    println!(
        "enrolled as {} (state: {}, max_exec_mode: {})",
        resp.worker_id, resp.state, max_exec_mode
    );
    // The hub decides the state (an auto-approving enrollment token comes
    // back ACTIVE). Telling the operator to approve a node that is already
    // active is misleading, so the instruction follows the real state.
    println!("{}", enrollment_state_message(&resp.state));
    0
}

fn set_max_exec_mode(state_dir: &str, args: &[String]) -> Result<ExecMode, String> {
    if args.len() != 1 {
        return Err("usage: huginn-worker set-max-exec-mode <whitelist|custom|unrestricted> [--state-dir DIR]".to_string());
    }
    let mode = parse_exec_mode(&args[0])?;
    let path = config::state_path(state_dir);
    match config::with_state_lock(&path, true, |state| {
        state.max_exec_mode = Some(mode);
        Ok(((), true))
    }) {
        Ok(_) => Ok(mode),
        Err(e) => Err(e.to_string()),
    }
}

fn cmd_set_max_exec_mode(state_dir: &str, args: &[String]) -> i32 {
    match set_max_exec_mode(state_dir, args) {
        Ok(mode) => {
            println!("max_exec_mode set to {mode}; restart the huginn-worker service to apply it");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn set_hub_ca(state_dir: &str, args: &[String]) -> Result<String, String> {
    if args.len() != 1 {
        return Err("usage: huginn-worker set-hub-ca <path> [--state-dir DIR]".to_string());
    }
    let ca_path = &args[0];
    if !std::path::Path::new(ca_path).is_absolute() {
        return Err(format!("hub CA path must be absolute: {ca_path}"));
    }
    hubclient::load_ca_certificate(ca_path).map_err(|e| e.to_string())?;
    let path = config::state_path(state_dir);
    match config::with_state_lock(&path, true, |state| {
        state.ca_cert_path = Some(ca_path.clone());
        Ok(((), true))
    }) {
        Ok(_) => Ok(ca_path.clone()),
        Err(e) => Err(e.to_string()),
    }
}

fn cmd_set_hub_ca(state_dir: &str, args: &[String]) -> i32 {
    match set_hub_ca(state_dir, args) {
        Ok(ca_path) => {
            println!(
                "ca_cert_path set to {ca_path}; restart the huginn-worker service to apply it"
            );
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn set_allow_downgrade_to(state_dir: &str, args: &[String]) -> Result<Option<String>, String> {
    if args.len() != 1 {
        return Err(
            "usage: huginn-worker set-allow-downgrade-to <version|--clear> [--state-dir DIR]"
                .to_string(),
        );
    }
    let value = if args[0] == "--clear" {
        None
    } else {
        Some(crate::update::normalize_downgrade_version(&args[0])?)
    };
    let to_store = value.clone();
    let path = config::state_path(state_dir);
    match config::with_state_lock(&path, true, |state| {
        state.allow_downgrade_to = to_store;
        Ok(((), true))
    }) {
        Ok(_) => Ok(value),
        Err(e) => Err(e.to_string()),
    }
}

fn cmd_set_allow_downgrade_to(state_dir: &str, args: &[String]) -> i32 {
    match set_allow_downgrade_to(state_dir, args) {
        Ok(Some(version)) => {
            println!(
                "allow_downgrade_to set to {version}; cleared after a successful update to that version"
            );
            0
        }
        Ok(None) => {
            println!("allow_downgrade_to cleared");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn parse_bool_arg(raw: &str) -> Result<bool, String> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("invalid boolean '{raw}' (expected true or false)")),
    }
}

fn set_browser_allow_private_network(state_dir: &str, args: &[String]) -> Result<bool, String> {
    if args.len() != 1 {
        return Err(
            "usage: huginn-worker set-browser-allow-private-network <true|false> [--state-dir DIR]"
                .to_string(),
        );
    }
    let value = parse_bool_arg(&args[0])?;
    let path = config::state_path(state_dir);
    match config::with_state_lock(&path, true, |state| {
        state.browser_allow_private_network = value;
        Ok(((), true))
    }) {
        Ok(_) => Ok(value),
        Err(e) => Err(e.to_string()),
    }
}

fn browser_allow_private_network_set_message(value: bool) -> String {
    format!("browser_allow_private_network set to {value}; applies to the next browser task")
}

fn cmd_set_browser_allow_private_network(state_dir: &str, args: &[String]) -> i32 {
    match set_browser_allow_private_network(state_dir, args) {
        Ok(value) => {
            println!("{}", browser_allow_private_network_set_message(value));
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn ignored_browser_env_warning(present: bool) -> Option<&'static str> {
    present.then_some(
        "huginn-worker: warning: HUGINN_BROWSER_ALLOW_PRIVATE_NETWORK is ignored; \
         set browser_allow_private_network in worker.json with \
         `huginn-worker set-browser-allow-private-network true` (applies to the next browser task)",
    )
}

/// What to tell the operator after an enrollment, based on the state the hub
/// actually returned (an auto-approving token comes back ACTIVE).
fn enrollment_state_message(state: &str) -> String {
    match state {
        "pending" => {
            "the VM is PENDING: approve it in the dashboard before it can run tasks".to_string()
        }
        "active" => "the VM is ACTIVE: it can already receive tasks".to_string(),
        other => format!("the VM state is '{other}'; check the dashboard"),
    }
}

async fn cmd_run(state_dir: &str) -> i32 {
    #[cfg(windows)]
    {
        // When the SCM launched us, run under the service dispatcher (this
        // blocks until the service stops); a console run falls through.
        match service::run_as_service(state_dir) {
            Ok(true) => return 0, // service ran and reported Stopped
            Ok(false) => {}
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        }
    }
    run_console(state_dir).await
}

/// Console mode: SIGINT/SIGTERM (ctrl-c on Windows) → clean shutdown.
async fn run_console(state_dir: &str) -> i32 {
    // SIGINT/SIGTERM → clean shutdown so the loop can exit.
    let (shutdown_tx, shutdown_rx) = watch::channel(());
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut term = match signal(SignalKind::terminate()) {
                Ok(s) => s,
                Err(_) => {
                    let _ = ctrl_c.await;
                    let _ = shutdown_tx.send(());
                    return;
                }
            };
            tokio::select! {
                _ = ctrl_c => {},
                _ = term.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
        let _ = shutdown_tx.send(());
    });

    run_agent(state_dir, shutdown_rx).await
}

/// Loads the state, builds the hub client, and runs the agent loop until a
/// clean shutdown or an applied update. Shared by console mode and the
/// Windows service entry point. Returns the process exit code.
async fn run_agent(state_dir: &str, shutdown_rx: watch::Receiver<()>) -> i32 {
    if let Some(warning) = ignored_browser_env_warning(
        std::env::var_os("HUGINN_BROWSER_ALLOW_PRIVATE_NETWORK").is_some(),
    ) {
        eprintln!("{warning}");
    }
    #[cfg(target_os = "linux")]
    crate::browser::cleanup_stale_units().await;

    let state = match config::load(&config::state_path(state_dir)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: load state (did you enroll?): {e}");
            return 1;
        }
    };
    let client = match Client::new(Options {
        base_url: state.hub_url.clone(),
        worker_id: state.worker_id.clone(),
        worker_secret: state.worker_secret.clone(),
        allow_insecure: state.allow_insecure_transport,
        ca_cert_path: state.ca_cert_path.clone(),
    }) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let a = Arc::new(agent::Agent::new(
        Arc::new(client),
        state,
        state_dir,
        shutdown_rx,
    ));
    // A clean return means either a clean shutdown or an applied update; exit
    // 0 so the supervisor relaunches the (possibly new) binary.
    match a.run().await {
        Ok(()) => 0,
        Err(e) => {
            let _ = std::io::stderr().write_fmt(format_args!("error: {e}\n"));
            1
        }
    }
}

async fn cmd_install_service(state_dir: &str, args: &[String]) -> i32 {
    let binary_path = args
        .first()
        .cloned()
        .unwrap_or_else(|| config::DEFAULT_BINARY_PATH.to_string());
    #[cfg(unix)]
    {
        let unit_path = format!("/etc/systemd/system/{}.service", service::SERVICE_NAME);
        match service::install(&unit_path, &binary_path, state_dir).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        }
    }
    #[cfg(windows)]
    {
        match service::install(&binary_path, state_dir) {
            Ok(()) => {
                println!(
                    "service {} installed (auto-start, LocalSystem)",
                    service::SERVICE_NAME
                );
                0
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    static ENROLL_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn the_enrollment_message_follows_the_real_state() {
        // The hub decides the state; an auto-approving token comes back
        // ACTIVE, and telling the operator to approve it would be wrong.
        assert!(super::enrollment_state_message("pending").contains("PENDING"));
        assert!(super::enrollment_state_message("active").contains("ACTIVE"));
        assert!(!super::enrollment_state_message("active").contains("approve"));
        assert!(super::enrollment_state_message("revoked").contains("revoked"));
    }

    use super::*;

    #[test]
    fn test_goarch_maps_go_names() {
        // Whatever this build's ARCH is, the mapping must be Go's GOARCH.
        match std::env::consts::ARCH {
            "x86_64" => assert_eq!(goarch(), "amd64"),
            "aarch64" => assert_eq!(goarch(), "arm64"),
            other => assert_eq!(goarch(), other),
        }
    }

    #[test]
    fn test_parse_state_dir_extracts_flag() {
        let mut dir = config::DEFAULT_STATE_DIR.to_string();
        let rest = parse_state_dir(
            &[
                "--state-dir".to_string(),
                "/x".to_string(),
                "extra".to_string(),
            ],
            &mut dir,
        );
        assert_eq!(dir, "/x");
        assert_eq!(rest, vec!["extra".to_string()]);

        // A dangling --state-dir is kept as a positional arg, not silently eaten.
        let mut dir2 = String::new();
        let rest2 = parse_state_dir(&["--state-dir".to_string()], &mut dir2);
        assert_eq!(rest2, vec!["--state-dir".to_string()]);
    }

    #[test]
    fn enroll_max_exec_mode_defaults_and_preserves_existing() {
        fn resolve(args: &[String], state_dir: &str) -> Result<ExecMode, String> {
            let existing = config::load(&config::state_path(state_dir))
                .ok()
                .and_then(|state| state.max_exec_mode);
            parse_enroll_max_exec_mode(args).map(|cli| choose_max_exec_mode(cli, existing))
        }
        let dir = config::testutil::temp_dir("enroll-resolve");
        let state_dir = dir.to_str().unwrap();
        assert_eq!(resolve(&[], state_dir), Ok(ExecMode::Whitelist));

        let path = config::state_path(state_dir);
        config::save(
            &path,
            &State {
                hub_url: "https://hub.example.com".into(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                max_exec_mode: Some(ExecMode::Custom),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(resolve(&[], state_dir), Ok(ExecMode::Custom));
        assert_eq!(
            resolve(
                &["--max-exec-mode".into(), "unrestricted".into()],
                state_dir
            ),
            Ok(ExecMode::Unrestricted)
        );
        assert!(resolve(&["--max-exec-mode".into(), "bogus".into()], state_dir).is_err());
    }

    #[tokio::test]
    async fn enroll_writes_cap_and_invalid_option_does_not_contact_hub() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = ENROLL_ENV_LOCK.lock().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/worker/enroll"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "worker_id": "w1",
                "worker_secret": "s1",
                "state": "active"
            })))
            .mount(&server)
            .await;
        std::env::set_var("HUB_URL", server.uri());
        std::env::set_var("TOKEN", "tok");
        std::env::set_var("HUGINN_ALLOW_INSECURE", "1");
        std::env::remove_var("HUGINN_CA_CERT");
        std::env::remove_var("HUB_CA_CERT");

        let d1 = config::testutil::temp_dir("enroll-default");
        let code = cmd_enroll(d1.to_str().unwrap(), &[]).await;
        assert_eq!(code, 0);
        let s1 = config::load(&config::state_path(d1.to_str().unwrap())).unwrap();
        assert_eq!(s1.max_exec_mode, Some(ExecMode::Whitelist));

        let d2 = config::testutil::temp_dir("enroll-option");
        let code = cmd_enroll(
            d2.to_str().unwrap(),
            &["--max-exec-mode".into(), "unrestricted".into()],
        )
        .await;
        assert_eq!(code, 0);
        let s2 = config::load(&config::state_path(d2.to_str().unwrap())).unwrap();
        assert_eq!(s2.max_exec_mode, Some(ExecMode::Unrestricted));

        let d3 = config::testutil::temp_dir("enroll-preserve");
        config::save(
            &config::state_path(d3.to_str().unwrap()),
            &State {
                hub_url: "https://old.invalid".into(),
                worker_id: "old".into(),
                worker_secret: "old-secret".into(),
                max_exec_mode: Some(ExecMode::Custom),
                browser_allow_private_network: true,
                ..Default::default()
            },
        )
        .unwrap();
        let code = cmd_enroll(d3.to_str().unwrap(), &[]).await;
        assert_eq!(code, 0);
        let s3 = config::load(&config::state_path(d3.to_str().unwrap())).unwrap();
        assert_eq!(s3.max_exec_mode, Some(ExecMode::Custom));
        assert!(
            s3.browser_allow_private_network,
            "re-enrolling must preserve the local browser private-network setting"
        );

        let requests_before = server.received_requests().await.unwrap().len();
        let d4 = config::testutil::temp_dir("enroll-invalid");
        let code = cmd_enroll(
            d4.to_str().unwrap(),
            &["--max-exec-mode".into(), "bogus".into()],
        )
        .await;
        assert_eq!(code, 1);
        assert!(!config::state_path(d4.to_str().unwrap()).exists());
        let requests_after = server.received_requests().await.unwrap().len();
        assert_eq!(
            requests_before, requests_after,
            "invalid mode must fail before calling the hub"
        );
    }

    #[tokio::test]
    async fn enroll_rereads_local_settings_under_the_lock_before_writing() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let _env = ENROLL_ENV_LOCK.lock().await;
        let server = MockServer::start().await;
        let dir = config::testutil::temp_dir("enroll-concurrent");
        let state_dir = dir.to_str().unwrap().to_string();
        let state_path = config::state_path(&state_dir);
        let write_path = state_path.clone();
        Mock::given(method("POST"))
            .and(path("/api/worker/enroll"))
            .respond_with(move |_request: &Request| {
                config::save(
                    &write_path,
                    &State {
                        hub_url: "https://old.invalid".into(),
                        worker_id: "old".into(),
                        worker_secret: "old-secret".into(),
                        max_exec_mode: Some(ExecMode::Custom),
                        browser_allow_private_network: true,
                        allow_downgrade_to: Some("v1.9.0".into()),
                        ..Default::default()
                    },
                )
                .expect("write state during enrollment");
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "worker_id": "w1",
                    "worker_secret": "s1",
                    "state": "active"
                }))
            })
            .mount(&server)
            .await;
        std::env::set_var("HUB_URL", server.uri());
        std::env::set_var("TOKEN", "tok");
        std::env::set_var("HUGINN_ALLOW_INSECURE", "1");
        std::env::remove_var("HUGINN_CA_CERT");
        std::env::remove_var("HUB_CA_CERT");

        let code = cmd_enroll(&state_dir, &[]).await;
        assert_eq!(code, 0);
        let state = config::load(&state_path).unwrap();
        assert_eq!(state.worker_id, "w1");
        assert_eq!(
            state.max_exec_mode,
            Some(ExecMode::Custom),
            "a max_exec_mode written during enrollment must be preserved"
        );
        assert!(
            state.browser_allow_private_network,
            "a browser_allow_private_network written during enrollment must be preserved"
        );
        assert_eq!(
            state.allow_downgrade_to.as_deref(),
            Some("v1.9.0"),
            "an allow_downgrade_to written during enrollment must be preserved"
        );
    }

    #[tokio::test]
    async fn enroll_succeeds_with_unreadable_worker_json_and_uses_defaults() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = ENROLL_ENV_LOCK.lock().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/worker/enroll"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "worker_id": "w1",
                "worker_secret": "s1",
                "state": "active"
            })))
            .mount(&server)
            .await;
        std::env::set_var("HUB_URL", server.uri());
        std::env::set_var("TOKEN", "tok");
        std::env::set_var("HUGINN_ALLOW_INSECURE", "1");
        std::env::remove_var("HUGINN_CA_CERT");
        std::env::remove_var("HUB_CA_CERT");

        let dir = config::testutil::temp_dir("enroll-unreadable");
        let state_dir = dir.to_str().unwrap().to_string();
        let state_path = config::state_path(&state_dir);
        std::fs::write(&state_path, b"{ this is not valid json").unwrap();

        let code = cmd_enroll(&state_dir, &[]).await;
        assert_eq!(code, 0);
        let state = config::load(&state_path).unwrap();
        assert_eq!(state.worker_id, "w1");
        assert_eq!(state.max_exec_mode, Some(ExecMode::Whitelist));
        assert!(!state.browser_allow_private_network);
        assert_eq!(state.allow_downgrade_to, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_waits_for_the_state_lock_before_writing_even_without_state_file() {
        use std::time::Duration;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = ENROLL_ENV_LOCK.lock().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/worker/enroll"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "worker_id": "w1",
                "worker_secret": "s1",
                "state": "active"
            })))
            .mount(&server)
            .await;
        std::env::set_var("HUB_URL", server.uri());
        std::env::set_var("TOKEN", "tok");
        std::env::set_var("HUGINN_ALLOW_INSECURE", "1");
        std::env::remove_var("HUGINN_CA_CERT");
        std::env::remove_var("HUB_CA_CERT");

        let dir = config::testutil::temp_dir("enroll-lock");
        let state_dir = dir.to_str().unwrap().to_string();
        assert!(!config::state_path(&state_dir).exists());
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("worker.json.lock"))
            .expect("open lock file");
        lock_file.lock().expect("hold the lock");

        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let thread_dir = state_dir.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let code = rt.block_on(cmd_enroll(&thread_dir, &[]));
            let _ = tx.blocking_send(code);
        });

        let early = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
        assert!(
            early.is_err(),
            "enroll must wait for the state lock, got {early:?}"
        );
        assert!(
            !config::state_path(&state_dir).exists(),
            "worker.json must not be written while the lock is held"
        );

        lock_file.unlock().expect("release the lock");
        drop(lock_file);
        let code = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("enroll must finish after the lock is released")
            .expect("channel");
        handle.await.expect("enroll task");
        assert_eq!(code, 0);
        assert!(config::state_path(&state_dir).exists());
    }

    #[test]
    fn set_max_exec_mode_changes_only_that_field() {
        let dir = config::testutil::temp_dir("set-cap");
        let state_dir = dir.to_str().unwrap();
        let path = config::state_path(state_dir);
        let state = State {
            hub_url: "https://hub.example.com".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allowed_release_domains: Some(vec!["extra.example.com".into()]),
            binary_path: "/srv/huginn".into(),
            allow_insecure_transport: true,
            max_exec_mode: Some(ExecMode::Whitelist),
            ca_cert_path: Some("/ca.pem".into()),
            browser_allow_private_network: false,
            allow_downgrade_to: None,
        };
        config::save(&path, &state).unwrap();
        let before: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            cmd_set_max_exec_mode(state_dir, &["unrestricted".to_string()]),
            0
        );
        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut expected = before.clone();
        expected["max_exec_mode"] = serde_json::json!("unrestricted");
        assert_eq!(after, expected);
        let loaded = config::load(&path).unwrap();
        assert_eq!(
            loaded.allowed_release_domains,
            state.allowed_release_domains
        );
        assert_eq!(loaded.binary_path, state.binary_path);
        assert_eq!(loaded.max_exec_mode, Some(ExecMode::Unrestricted));

        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(cmd_set_max_exec_mode(state_dir, &["bogus".to_string()]), 1);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn set_allow_downgrade_to_changes_only_that_field_and_clears() {
        let dir = config::testutil::temp_dir("set-allow-downgrade");
        let state_dir = dir.to_str().unwrap();
        let path = config::state_path(state_dir);
        let state = State {
            hub_url: "https://hub.example.com".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allowed_release_domains: Some(vec!["extra.example.com".into()]),
            binary_path: "/srv/huginn".into(),
            allow_insecure_transport: true,
            max_exec_mode: Some(ExecMode::Custom),
            ca_cert_path: Some("/ca.pem".into()),
            browser_allow_private_network: true,
            allow_downgrade_to: None,
        };
        config::save(&path, &state).unwrap();
        let before: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();

        assert_eq!(
            cmd_set_allow_downgrade_to(state_dir, &["1.2.3".to_string()]),
            0
        );
        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut expected = before.clone();
        expected["allow_downgrade_to"] = serde_json::json!("v1.2.3");
        assert_eq!(after, expected);
        assert_eq!(
            config::load(&path).unwrap().allow_downgrade_to,
            Some("v1.2.3".to_string())
        );

        assert_eq!(
            cmd_set_allow_downgrade_to(state_dir, &["v1.2.4".to_string()]),
            0
        );
        assert_eq!(
            config::load(&path).unwrap().allow_downgrade_to,
            Some("v1.2.4".to_string())
        );

        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            cmd_set_allow_downgrade_to(state_dir, &["not-a-version".to_string()]),
            1
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        assert_eq!(
            cmd_set_allow_downgrade_to(state_dir, &["--clear".to_string()]),
            0
        );
        let cleared = config::load(&path).unwrap();
        assert_eq!(cleared.allow_downgrade_to, None);
        assert_eq!(cleared.max_exec_mode, Some(ExecMode::Custom));
        assert_eq!(cleared.ca_cert_path, Some("/ca.pem".into()));
        let cleared: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(cleared.get("allow_downgrade_to").is_none());
    }

    #[test]
    fn set_allow_downgrade_to_normalizes_and_refuses_prerelease_or_metadata() {
        let dir = config::testutil::temp_dir("set-allow-downgrade-normalize");
        let state_dir = dir.to_str().unwrap();
        let path = config::state_path(state_dir);
        config::save(
            &path,
            &State {
                hub_url: "https://hub.example.com".into(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(
            set_allow_downgrade_to(state_dir, &["1.9.0".to_string()]),
            Ok(Some("v1.9.0".to_string()))
        );
        assert_eq!(
            config::load(&path).unwrap().allow_downgrade_to,
            Some("v1.9.0".to_string())
        );
        assert_eq!(
            set_allow_downgrade_to(state_dir, &["v1.9.1".to_string()]),
            Ok(Some("v1.9.1".to_string()))
        );
        assert_eq!(
            config::load(&path).unwrap().allow_downgrade_to,
            Some("v1.9.1".to_string())
        );

        let bytes = std::fs::read(&path).unwrap();
        for raw in ["v1.9.0-rc1", "1.9.0-rc1", "v1.9.0+build.1", "1.9.0+x"] {
            let err = set_allow_downgrade_to(state_dir, &[raw.to_string()])
                .expect_err("pre-release and build metadata must be refused");
            assert!(err.contains("vX.Y.Z"), "{raw}: {err}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{raw}");
        }
    }

    #[test]
    fn set_browser_allow_private_network_changes_only_that_field() {
        let dir = config::testutil::temp_dir("set-browser-private");
        let state_dir = dir.to_str().unwrap();
        let path = config::state_path(state_dir);
        let state = State {
            hub_url: "https://hub.example.com".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            max_exec_mode: Some(ExecMode::Custom),
            ..Default::default()
        };
        config::save(&path, &state).unwrap();
        let before: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            cmd_set_browser_allow_private_network(state_dir, &["true".to_string()]),
            0
        );
        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut expected = before.clone();
        expected["browser_allow_private_network"] = serde_json::json!(true);
        assert_eq!(after, expected);
        let loaded = config::load(&path).unwrap();
        assert!(loaded.browser_allow_private_network);
        assert_eq!(loaded.max_exec_mode, Some(ExecMode::Custom));

        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            cmd_set_browser_allow_private_network(state_dir, &["bogus".to_string()]),
            1
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        assert_eq!(
            cmd_set_browser_allow_private_network(state_dir, &["false".to_string()]),
            0
        );
        assert!(!config::load(&path).unwrap().browser_allow_private_network);
    }

    #[test]
    fn legacy_browser_private_network_env_warns() {
        assert!(ignored_browser_env_warning(false).is_none());
        let warning = ignored_browser_env_warning(true).expect("warning");
        assert!(warning.contains("HUGINN_BROWSER_ALLOW_PRIVATE_NETWORK"));
        assert!(warning.contains("browser_allow_private_network"));
        assert!(warning.contains("ignored"));
    }

    #[test]
    fn browser_private_network_messages_point_to_next_task() {
        let message = browser_allow_private_network_set_message(true);
        assert!(
            message.contains("applies to the next browser task"),
            "{message}"
        );
        assert!(!message.contains("restart"), "{message}");
        let warning = ignored_browser_env_warning(true).expect("warning");
        assert!(
            warning.contains("applies to the next browser task"),
            "{warning}"
        );
        assert!(!warning.contains("restart"), "{warning}");
    }

    #[test]
    fn set_max_exec_mode_waits_for_state_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = config::testutil::temp_dir("set-cap-lock");
        let state_dir = dir.to_str().unwrap().to_string();
        let path = config::state_path(&state_dir);
        config::save(
            &path,
            &State {
                hub_url: "https://hub.example.com".into(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                max_exec_mode: Some(ExecMode::Whitelist),
                ..Default::default()
            },
        )
        .unwrap();

        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("worker.json.lock"))
            .expect("open lock file");
        lock_file.lock().expect("hold the lock");

        let (tx, rx) = mpsc::channel();
        let thread_dir = state_dir.clone();
        let handle = std::thread::spawn(move || {
            let res = set_max_exec_mode(&thread_dir, &["unrestricted".to_string()]);
            let _ = tx.send(res);
        });

        let early = rx.recv_timeout(Duration::from_millis(300));
        assert!(
            matches!(early, Err(mpsc::RecvTimeoutError::Timeout)),
            "set-max-exec-mode must wait for the state lock, got {early:?}"
        );

        lock_file.unlock().expect("release the lock");
        drop(lock_file);
        let result = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("set-max-exec-mode must finish after the lock is released");
        assert_eq!(result, Ok(ExecMode::Unrestricted));
        handle.join().unwrap();
        let loaded = config::load(&path).unwrap();
        assert_eq!(loaded.max_exec_mode, Some(ExecMode::Unrestricted));
    }

    fn write_valid_test_ca(dir: &std::path::Path) -> String {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("self-signed cert");
        let path = dir.join("hub-ca.crt");
        std::fs::write(&path, certified.cert.pem()).expect("write ca");
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn set_hub_ca_changes_only_that_field() {
        let dir = config::testutil::temp_dir("set-hub-ca");
        let state_dir = dir.to_str().unwrap();
        let path = config::state_path(state_dir);
        let state = State {
            hub_url: "https://hub.example.com".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            allowed_release_domains: Some(vec!["extra.example.com".into()]),
            binary_path: "/srv/huginn".into(),
            allow_insecure_transport: true,
            max_exec_mode: Some(ExecMode::Custom),
            ca_cert_path: Some("/old-ca.pem".into()),
            browser_allow_private_network: true,
            allow_downgrade_to: None,
        };
        config::save(&path, &state).unwrap();
        let before: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let ca_path = write_valid_test_ca(&dir);
        assert_eq!(cmd_set_hub_ca(state_dir, std::slice::from_ref(&ca_path)), 0);
        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut expected = before.clone();
        expected["ca_cert_path"] = serde_json::json!(ca_path);
        assert_eq!(after, expected);
        let loaded = config::load(&path).unwrap();
        assert_eq!(loaded.ca_cert_path, Some(ca_path));
        assert_eq!(loaded.max_exec_mode, Some(ExecMode::Custom));
        assert_eq!(
            loaded.allowed_release_domains,
            state.allowed_release_domains
        );
        assert_eq!(loaded.binary_path, state.binary_path);
        assert!(loaded.browser_allow_private_network);
        assert!(loaded.allow_insecure_transport);
    }

    #[test]
    fn set_hub_ca_refuses_bad_paths_without_changing_the_state() {
        let dir = config::testutil::temp_dir("set-hub-ca-bad");
        let state_dir = dir.to_str().unwrap();
        let path = config::state_path(state_dir);
        let state = State {
            hub_url: "https://hub.example.com".into(),
            worker_id: "w1".into(),
            worker_secret: "s1".into(),
            max_exec_mode: Some(ExecMode::Custom),
            ca_cert_path: Some("/old-ca.pem".into()),
            ..Default::default()
        };
        config::save(&path, &state).unwrap();
        let bytes = std::fs::read(&path).unwrap();

        let err = set_hub_ca(state_dir, &["hub-ca.crt".to_string()])
            .expect_err("a relative path must be refused");
        assert!(err.contains("absolute"), "unexpected error: {err}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        let missing = dir.join("missing.pem").to_str().unwrap().to_string();
        let err = set_hub_ca(state_dir, &[missing]).expect_err("a missing file must be refused");
        assert!(err.contains("cannot be read"), "unexpected error: {err}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        let not_pem = dir.join("not-pem.pem");
        std::fs::write(&not_pem, b"this is not a certificate").unwrap();
        let not_pem = not_pem.to_str().unwrap().to_string();
        let err = set_hub_ca(state_dir, &[not_pem]).expect_err("a non-PEM file must be refused");
        assert!(err.contains("PEM certificate"), "unexpected error: {err}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        let ca_path = write_valid_test_ca(&dir);
        assert_eq!(cmd_set_hub_ca(state_dir, std::slice::from_ref(&ca_path)), 0);
        assert_eq!(config::load(&path).unwrap().ca_cert_path, Some(ca_path));
    }

    #[test]
    fn set_hub_ca_fails_when_worker_json_is_missing() {
        let dir = config::testutil::temp_dir("set-hub-ca-no-state");
        let state_dir = dir.to_str().unwrap();
        let ca_path = write_valid_test_ca(&dir);
        assert_eq!(cmd_set_hub_ca(state_dir, &[ca_path]), 1);
        assert!(!config::state_path(state_dir).exists());
    }

    #[test]
    fn set_hub_ca_waits_for_state_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = config::testutil::temp_dir("set-hub-ca-lock");
        let state_dir = dir.to_str().unwrap().to_string();
        let path = config::state_path(&state_dir);
        config::save(
            &path,
            &State {
                hub_url: "https://hub.example.com".into(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let ca_path = write_valid_test_ca(&dir);

        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("worker.json.lock"))
            .expect("open lock file");
        lock_file.lock().expect("hold the lock");

        let (tx, rx) = mpsc::channel();
        let thread_dir = state_dir.clone();
        let thread_ca = ca_path.clone();
        let handle = std::thread::spawn(move || {
            let res = set_hub_ca(&thread_dir, &[thread_ca]);
            let _ = tx.send(res);
        });

        let early = rx.recv_timeout(Duration::from_millis(300));
        assert!(
            matches!(early, Err(mpsc::RecvTimeoutError::Timeout)),
            "set-hub-ca must wait for the state lock, got {early:?}"
        );

        lock_file.unlock().expect("release the lock");
        drop(lock_file);
        let result = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("set-hub-ca must finish after the lock is released");
        assert_eq!(result, Ok(ca_path.clone()));
        handle.join().unwrap();
        let loaded = config::load(&path).unwrap();
        assert_eq!(loaded.ca_cert_path, Some(ca_path));
    }

    #[cfg(unix)]
    #[test]
    fn test_os_name_is_linux() {
        assert_eq!(os_name(), "linux");
    }

    #[cfg(windows)]
    #[test]
    fn test_os_name_is_windows() {
        assert_eq!(os_name(), "windows");
    }
}
