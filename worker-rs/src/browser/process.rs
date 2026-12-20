//! The `obscura serve` engine, run as a per-task transient systemd unit
//! (`systemd-run --quiet --collect --service-type=exec
//! --unit=huginn-obscura-<id>`), with its own dynamic user, filesystem and
//! network sandbox. Linux only (the parent module is
//! `#[cfg(target_os = "linux")]`).

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::process::Command;

use super::ensure_obscura_installed;

/// How long `spawn_obscura` waits for the port to accept connections.
const PORT_READY_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval for the port-readiness loop.
const READY_POLL: Duration = Duration::from_millis(100);
/// How often the readiness loop checks whether the unit already failed.
const STATE_POLL: Duration = Duration::from_millis(500);
/// Timeout for one `systemctl stop` call.
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for the `systemd-run` launch call itself.
const SYSTEMD_RUN_TIMEOUT: Duration = Duration::from_secs(15);
/// Margin added to the task timeout for the unit's `RuntimeMaxSec`.
const RUNTIME_MAX_MARGIN_SECS: u64 = 30;

/// Neutral in-unit path where the pinned engine version directory is exposed
/// read-only (the worker's install/state directories stay inaccessible).
const ENGINE_BIND_PATH: &str = "/run/huginn-obscura-engine";

/// Default per-worker memory cap (MB), applied as systemd `MemoryMax=`.
/// `HUGINN_BROWSER_MAX_RSS_MB` keeps its name and clamping.
pub(crate) const DEFAULT_MAX_RSS_MB: u64 = 512;

/// Address ranges denied in the default sandbox: loopback, link-local,
/// private and shared address space (IPv4 and IPv6).
const DEFAULT_IP_DENY: &str = "127.0.0.0/8 ::1/128 0.0.0.0/8 10.0.0.0/8 \
     172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 fc00::/7 fe80::/10";

/// When the operator explicitly allows private networking, only the
/// loopback, unspecified and cloud-metadata ranges stay denied. The task's
/// own address is still allowed by the per-task `/32` exception.
const PRIVATE_ALLOWED_IP_DENY: &str = "127.0.0.0/8 ::1/128 0.0.0.0/8 169.254.0.0/16 \
     100.100.100.200/32 fd00:ec2::254/128 fd20:ce::254/128";

/// Random CDP bearer token: 32 bytes from `/dev/urandom`, hex-encoded (64
/// chars). Obscura requires ≥ 32 bytes. Never logged, never in Debug, never
/// in argv.
pub(crate) fn random_cdp_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut file = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    file.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok(hex::encode(bytes))
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    let mut file = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    file.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Parse `HUGINN_BROWSER_MAX_RSS_MB` into a clamped memory cap.
/// Unset or unparsable → [`DEFAULT_MAX_RSS_MB`]; out-of-range values are
/// clamped into 64..=8192 MB.
pub(crate) fn parse_max_rss_mb(raw: Option<&str>) -> u64 {
    let Some(raw) = raw else {
        return DEFAULT_MAX_RSS_MB;
    };
    match raw.trim().parse::<u64>() {
        Ok(mb) => mb.clamp(64, 8192),
        Err(_) => DEFAULT_MAX_RSS_MB,
    }
}

/// Spawn options. `allow_private_network` comes from the root-only
/// `worker.json` field `browser_allow_private_network` (CLI
/// `set-browser-allow-private-network`), never from the hub.
#[derive(Debug, Clone)]
pub struct ObscuraSpawn {
    pub allow_private_network: bool,
    /// Per-task memory cap (MB) applied as systemd `MemoryMax=`.
    pub max_rss_mb: u64,
    /// Whole-task timeout; the unit gets `RuntimeMaxSec` + a margin.
    pub timeout: Duration,
    /// Task id used to name the transient unit (validated). Empty generates
    /// a random id for direct callers/tests.
    pub task_id: String,
}

impl Default for ObscuraSpawn {
    fn default() -> Self {
        Self {
            allow_private_network: false,
            max_rss_mb: parse_max_rss_mb(
                std::env::var("HUGINN_BROWSER_MAX_RSS_MB").ok().as_deref(),
            ),
            timeout: Duration::from_secs(super::DEFAULT_TIMEOUT_SECONDS),
            task_id: String::new(),
        }
    }
}

/// The inputs to one transient unit's argv. The token never enters here, so
/// it can never reach argv.
pub(crate) struct SandboxSpec {
    pub unit_short: String,
    pub engine_dir: PathBuf,
    pub state_dir: String,
    pub address: Ipv4Addr,
    pub port: u16,
    pub env_file: PathBuf,
    pub max_rss_mb: u64,
    pub runtime_max_secs: u64,
    pub allow_private_network: bool,
    pub resolvers: Vec<String>,
}

/// A running `obscura serve` unit: its transient systemd unit, loopback
/// address/port and bearer token.
pub struct ObscuraProcess {
    pub(crate) unit_short: String,
    pub(crate) unit_full: String,
    pub(crate) address: Ipv4Addr,
    pub(crate) port: u16,
    pub(crate) token: String,
    pub(crate) stopped: bool,
}

impl fmt::Debug for ObscuraProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The token must never reach a log line via a Debug dump.
        f.debug_struct("ObscuraProcess")
            .field("unit", &self.unit_short)
            .field("address", &self.address)
            .field("port", &self.port)
            .finish()
    }
}

impl Drop for ObscuraProcess {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let unit = self.unit_full.clone();
        // Drop cannot await and must not block the tokio runtime: stop the
        // unit from a detached OS thread.
        std::thread::spawn(move || {
            let _ = std::process::Command::new("systemctl")
                .args(["stop", &unit])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        });
    }
}

impl ObscuraProcess {
    /// The browser-level CDP WebSocket endpoint (task loopback address only).
    pub(crate) fn ws_url(&self) -> String {
        format!("ws://{}:{}/devtools/browser", self.address, self.port)
    }

    /// The bearer token for the CDP handshake (never logged; never returned
    /// in an error).
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// The task's private loopback address (also bound as the worker's
    /// connection source so the unit's network filter accepts it).
    pub(crate) fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// MainPID of the unit (from systemd), for E2E sandbox checks.
    #[cfg(test)]
    pub(crate) async fn main_pid(&self) -> Option<u32> {
        unit_identity(&self.unit_full)
            .await
            .and_then(|identity| identity.main_pid)
    }

    /// Graceful shutdown: `systemctl stop` the unit (KillMode=control-group).
    pub async fn kill(mut self) {
        let stopped = stop_unit(&self.unit_full).await;
        self.stopped = stopped;
    }
}

// ---------------------------------------------------------------------------
// Sandbox prerequisites
// ---------------------------------------------------------------------------

/// Pure prerequisite check (unit-tested): systemd must be booted, `systemd-run`
/// must exist and cgroup v2 must be mounted. There is never a direct-spawn
/// fallback.
pub(crate) fn check_sandbox_support(
    systemd_system_dir: &Path,
    systemd_run: Option<&Path>,
    cgroup_v2: bool,
) -> Result<(), String> {
    if !systemd_system_dir.is_dir() {
        return Err(format!(
            "browser sandbox requires systemd ({} is missing); refusing to run the \
             browser engine unsandboxed",
            systemd_system_dir.display()
        ));
    }
    if systemd_run.is_none() {
        return Err(
            "browser sandbox requires systemd-run (not found in PATH); refusing to run \
             the browser engine unsandboxed"
                .to_owned(),
        );
    }
    if !cgroup_v2 {
        return Err(
            "browser sandbox requires cgroup v2 (unified hierarchy not mounted at \
             /sys/fs/cgroup); refusing to run the browser engine unsandboxed"
                .to_owned(),
        );
    }
    Ok(())
}

fn find_systemd_run() -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("systemd-run");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fallback in ["/usr/bin/systemd-run", "/bin/systemd-run"] {
        let path = PathBuf::from(fallback);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn cgroup_v2_mounted() -> bool {
    const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c"/sys/fs/cgroup".as_ptr(), &mut stat) };
    rc == 0 && stat.f_type as i64 == CGROUP2_SUPER_MAGIC
}

/// Machine resources read when spawning the sandbox. Production always uses
/// [`HostEnvironment::current`]; tests inject their own directories and
/// cgroup flag.
#[derive(Debug, Clone)]
pub(crate) struct HostEnvironment {
    pub(crate) env_parent: PathBuf,
    pub(crate) resolv_conf: PathBuf,
    pub(crate) systemd_system_dir: PathBuf,
    pub(crate) cgroup_v2: bool,
}

impl HostEnvironment {
    /// Values from the real machine. There is no environment variable or
    /// spawn option that can override them.
    pub(crate) fn current() -> Self {
        Self {
            env_parent: PathBuf::from("/run"),
            resolv_conf: PathBuf::from("/etc/resolv.conf"),
            systemd_system_dir: PathBuf::from("/run/systemd/system"),
            cgroup_v2: cgroup_v2_mounted(),
        }
    }
}

fn require_sandbox_support(host: &HostEnvironment) -> Result<PathBuf, String> {
    let run = find_systemd_run();
    check_sandbox_support(&host.systemd_system_dir, run.as_deref(), host.cgroup_v2)?;
    Ok(run.expect("checked above"))
}

// ---------------------------------------------------------------------------
// Addresses, unit names, resolvers
// ---------------------------------------------------------------------------

/// Map 24 random bits into the low 22 bits of 127.64.0.0/10 (second octet
/// 64..=127, never 127.0.0.x).
pub(crate) fn loopback_from_random(bytes: [u8; 3]) -> Ipv4Addr {
    let raw = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | bytes[2] as u32;
    let value = raw & 0x003F_FFFF;
    let second = 64 + ((value >> 16) & 0x3F) as u8;
    let third = ((value >> 8) & 0xFF) as u8;
    let fourth = (value & 0xFF) as u8;
    Ipv4Addr::new(127, second, third, fourth)
}

pub(crate) fn random_task_loopback() -> Result<Ipv4Addr, String> {
    Ok(loopback_from_random(random_bytes::<3>()?))
}

fn validate_task_id(task_id: &str) -> Result<(), String> {
    if task_id.is_empty()
        || task_id.len() > 128
        || !task_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "invalid browser task id {task_id:?}: expected 1-128 characters [A-Za-z0-9_-]"
        ));
    }
    Ok(())
}

pub(crate) fn unit_short_name(task_id: &str) -> Result<String, String> {
    validate_task_id(task_id)?;
    Ok(format!("huginn-obscura-{task_id}"))
}

fn resolve_unit_short(task_id: &str) -> Result<String, String> {
    if task_id.is_empty() {
        let bytes = random_bytes::<8>()?;
        Ok(format!("huginn-obscura-{}", hex::encode(bytes)))
    } else {
        unit_short_name(task_id)
    }
}

pub(crate) fn parse_resolv_ips(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(token) = parts.next() else {
            continue;
        };
        let Ok(ip) = token.parse::<IpAddr>() else {
            continue;
        };
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

pub(crate) fn resolver_cidr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => format!("{ip}/32"),
        IpAddr::V6(_) => format!("{ip}/128"),
    }
}

/// Cloud metadata addresses present in [`PRIVATE_ALLOWED_IP_DENY`].
const METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
const METADATA_V6_AWS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
const METADATA_V6_GCP: Ipv6Addr = Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254);

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Why a resolver must not enter `IPAddressAllow` (allow entries win over
/// `IPAddressDeny`), or None when it is safe to allow.
fn resolver_refusal_reason(ip: IpAddr) -> Option<&'static str> {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            if v4 == Ipv4Addr::LOCALHOST {
                Some("loopback 127.0.0.1 is never allowed")
            } else if v4.octets()[0] == 0 {
                Some("unspecified address 0.0.0.0 is never allowed")
            } else if v4.is_link_local() {
                Some("link-local 169.254.0.0/16 (cloud metadata range) is denied")
            } else if v4 == METADATA_V4 {
                Some("cloud metadata address 100.100.100.200 is denied")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6 == Ipv6Addr::LOCALHOST {
                Some("loopback ::1 is never allowed")
            } else if v6.is_unspecified() {
                Some("unspecified address :: is never allowed")
            } else if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                Some("link-local fe80::/10 is denied")
            } else if v6 == METADATA_V6_AWS {
                Some("cloud metadata address fd00:ec2::254 is denied")
            } else if v6 == METADATA_V6_GCP {
                Some("cloud metadata address fd20:ce::254 is denied")
            } else {
                None
            }
        }
    }
}

/// Filter the resolvers read from `/etc/resolv.conf` before they enter
/// `IPAddressAllow`. A resolver entry overrides `IPAddressDeny`, so loopback,
/// unspecified, link-local and cloud-metadata addresses are refused.
/// Other loopback addresses (systemd-resolved's 127.0.0.53/127.0.0.54) and
/// private/public addresses are kept. If every resolver is refused the task
/// fails before the unit is launched.
pub(crate) fn filter_resolvers(resolvers: &[IpAddr]) -> Result<Vec<IpAddr>, String> {
    let mut kept: Vec<IpAddr> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    for &ip in resolvers {
        if let Some(reason) = resolver_refusal_reason(ip) {
            let canonical = canonical_ip(ip);
            if canonical == ip {
                refused.push(format!("{ip}: {reason}"));
            } else {
                refused.push(format!("{ip} (canonical {canonical}): {reason}"));
            }
        } else {
            let canonical = canonical_ip(ip);
            if !kept.contains(&canonical) {
                kept.push(canonical);
            }
        }
    }
    if !resolvers.is_empty() && kept.is_empty() {
        return Err(format!(
            "refusing to launch the browser engine: every DNS resolver in /etc/resolv.conf is \
             refused ({}) — use systemd-resolved (127.0.0.53) or a DNS resolver on the network",
            refused.join(", ")
        ));
    }
    Ok(kept)
}

fn system_resolvers(resolv_conf: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(resolv_conf).unwrap_or_default();
    let kept = filter_resolvers(&parse_resolv_ips(&text))?;
    Ok(kept.into_iter().map(resolver_cidr).collect())
}

// ---------------------------------------------------------------------------
// Transient-unit argv + environment file
// ---------------------------------------------------------------------------

fn quote_systemd_path(path: &Path) -> String {
    let text = path.display().to_string();
    if text
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\')
    {
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        text
    }
}

fn inaccessible_paths(state_dir: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut add = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };
    add(PathBuf::from("/etc/huginn"));
    add(PathBuf::from("/etc/huginn/worker.json"));
    if !state_dir.is_empty() {
        let dir = PathBuf::from(state_dir);
        let config = dir.join("worker.json");
        add(dir);
        add(config);
    }
    paths
}

/// Build the exact `systemd-run` argv for one task. The token never enters
/// the argv.
pub(crate) fn build_launch_plan(spec: &SandboxSpec) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--quiet".into(),
        "--collect".into(),
        "--service-type=exec".into(),
        format!("--unit={}", spec.unit_short),
    ];

    let inaccessible = inaccessible_paths(&spec.state_dir)
        .iter()
        .map(|p| format!("-{}", quote_systemd_path(p)))
        .collect::<Vec<_>>()
        .join(" ");
    let bind = format!(
        "{}:{}",
        quote_systemd_path(&spec.engine_dir),
        ENGINE_BIND_PATH
    );
    let mut allow = vec![format!("{}/32", spec.address)];
    allow.extend(spec.resolvers.iter().cloned());
    let deny = if spec.allow_private_network {
        PRIVATE_ALLOWED_IP_DENY
    } else {
        DEFAULT_IP_DENY
    };

    // x86-64 V8 calls pkey_alloc/pkey_free/pkey_mprotect, not part of
    // @system-service in any systemd version (separate @pkey group); EPERM
    // returns an error instead of a kill.
    let properties = [
        "DynamicUser=yes".to_owned(),
        "NoNewPrivileges=yes".to_owned(),
        "CapabilityBoundingSet=".to_owned(),
        "AmbientCapabilities=".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "ProtectHome=yes".to_owned(),
        "PrivateTmp=yes".to_owned(),
        "PrivateDevices=yes".to_owned(),
        "ProtectKernelTunables=yes".to_owned(),
        "ProtectKernelModules=yes".to_owned(),
        "ProtectKernelLogs=yes".to_owned(),
        "ProtectControlGroups=yes".to_owned(),
        "ProtectProc=invisible".to_owned(),
        "ProtectClock=yes".to_owned(),
        "ProtectHostname=yes".to_owned(),
        "RestrictNamespaces=yes".to_owned(),
        "RestrictSUIDSGID=yes".to_owned(),
        "RestrictRealtime=yes".to_owned(),
        "LockPersonality=yes".to_owned(),
        "SystemCallFilter=@system-service pkey_alloc pkey_free pkey_mprotect".to_owned(),
        "SystemCallErrorNumber=EPERM".to_owned(),
        "SystemCallArchitectures=native".to_owned(),
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".to_owned(),
        format!("InaccessiblePaths={inaccessible}"),
        format!("BindReadOnlyPaths={bind}"),
        format!("EnvironmentFile={}", quote_systemd_path(&spec.env_file)),
        format!("MemoryMax={}M", spec.max_rss_mb),
        "MemorySwapMax=0".to_owned(),
        "TasksMax=256".to_owned(),
        format!("RuntimeMaxSec={}s", spec.runtime_max_secs),
        "KillMode=control-group".to_owned(),
        format!("IPAddressAllow={}", allow.join(" ")),
        format!("IPAddressDeny={deny}"),
    ];
    for property in properties {
        args.push(format!("--property={property}"));
    }
    if spec.allow_private_network {
        args.push("--setenv=OBSCURA_ALLOW_PRIVATE_NETWORK=1".into());
    }
    args.push("--".into());
    // systemd-run validates the command on the host filesystem before the
    // unit's mount namespace exists; /usr/bin/env is present on the host and
    // execs the bind-mounted engine inside the sandbox.
    args.push("/usr/bin/env".into());
    args.push(format!("{ENGINE_BIND_PATH}/obscura"));
    args.extend(
        [
            "serve",
            "--host",
            &spec.address.to_string(),
            "--port",
            &spec.port.to_string(),
            "--workers",
            "1",
            "--max-connections",
            "4",
        ]
        .iter()
        .map(|s| s.to_string()),
    );

    args
}

/// Root-owned 0700 directory under /run holding a 0600 EnvironmentFile. The
/// token never reaches `--setenv` (visible in `systemctl show`). Both the file
/// and its directory are removed as soon as the unit is launched, and on
/// every error path through `Drop`.
pub(crate) struct EnvFile {
    dir: PathBuf,
    path: PathBuf,
}

impl EnvFile {
    pub(crate) fn create(parent: &Path, token: &str) -> Result<Self, String> {
        let suffix = hex::encode(random_bytes::<8>()?);
        let dir = parent.join(format!("huginn-obscura-env-{suffix}"));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&dir)
            .map_err(|e| format!("create {}: {e}", dir.display()))?;
        if let Err(e) = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)) {
            let _ = std::fs::remove_dir(&dir);
            return Err(format!("chmod {}: {e}", dir.display()));
        }
        let path = dir.join("env");
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                return Err(format!("create {}: {e}", path.display()));
            }
        };
        if let Err(e) = file.write_all(format!("OBSCURA_CDP_TOKEN={token}\n").as_bytes()) {
            drop(file);
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(&dir);
            return Err(format!("write {}: {e}", path.display()));
        }
        Ok(Self { dir, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn cleanup(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

impl Drop for EnvFile {
    fn drop(&mut self) {
        self.cleanup();
    }
}

// ---------------------------------------------------------------------------
// CDP port ownership by unit
// ---------------------------------------------------------------------------

/// The inodes of every LISTEN socket bound to `address:port` (from
/// /proc/net/tcp, which stores IPv4 addresses little-endian in hex).
pub(crate) fn listening_socket_inodes(address: Ipv4Addr, port: u16) -> Option<Vec<u64>> {
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let wanted = format!("{:08X}:{port:04X}", u32::from_le_bytes(address.octets()));
    let mut inodes = Vec::new();
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        if f[1] != wanted || f[3] != "0A" {
            continue;
        }
        if let Ok(inode) = f[9].parse::<u64>() {
            if !inodes.contains(&inode) {
                inodes.push(inode);
            }
        }
    }
    Some(inodes)
}

/// All pids holding a socket with that inode (scan /proc/<pid>/fd). Returns
/// None when /proc cannot be enumerated at all.
pub(crate) fn pids_of_socket_inode(inode: u64) -> Option<Vec<u32>> {
    let wanted = format!("socket:[{inode}]");
    let entries = std::fs::read_dir("/proc").ok()?;
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                if link.to_string_lossy() == wanted && !pids.contains(&pid) {
                    pids.push(pid);
                }
            }
        }
    }
    Some(pids)
}

/// Whether a pid's unified cgroup (`0::` line) is exactly `control_group`.
pub(crate) fn cgroup_names_unit(cgroup_text: &str, control_group: &str) -> bool {
    let control_group = control_group.trim();
    if control_group.is_empty() {
        return false;
    }
    cgroup_text.lines().any(|line| {
        line.strip_prefix("0::")
            .is_some_and(|path| path == control_group)
    })
}

/// Ok(true) when pid belongs to the unit (MainPID or cgroup), Ok(false) when
/// it is definitely foreign, Err when membership cannot be determined.
fn pid_unit_membership(
    pid: u32,
    control_group: Option<&str>,
    main_pid: Option<u32>,
) -> Result<bool, String> {
    if main_pid == Some(pid) {
        return Ok(true);
    }
    let control_group = control_group
        .map(str::trim)
        .filter(|cg| !cg.is_empty())
        .ok_or_else(|| "the unit ControlGroup is empty or unknown".to_owned())?;
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|e| format!("cannot read /proc/{pid}/cgroup: {e}"))?;
    Ok(cgroup_names_unit(&cgroup, control_group))
}

/// Verify every listening socket on `address:port` belongs to `unit_full`
/// (MainPID via systemd, or the unit's exact ControlGroup path). An unknown
/// answer fails.
pub(crate) fn verify_port_ownership(
    address: Ipv4Addr,
    port: u16,
    unit_full: &str,
    main_pid: Option<u32>,
    control_group: Option<&str>,
) -> Result<(), String> {
    let inodes = listening_socket_inodes(address, port).ok_or_else(|| {
        format!("cannot verify the CDP port {address}:{port}: /proc/net/tcp is unreadable")
    })?;
    if inodes.is_empty() {
        return Err(format!(
            "cannot verify the CDP port {address}:{port}: no listening socket is visible"
        ));
    }
    let mut saw_owner = false;
    for inode in inodes {
        let pids = pids_of_socket_inode(inode).ok_or_else(|| {
            format!(
                "cannot verify the CDP port {address}:{port}: /proc cannot be scanned for socket inode {inode}"
            )
        })?;
        if pids.is_empty() {
            return Err(format!(
                "cannot verify the CDP port {address}:{port}: no process owns socket inode {inode}"
            ));
        }
        for pid in pids {
            saw_owner = true;
            match pid_unit_membership(pid, control_group, main_pid) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "the CDP port {address}:{port} is held by a foreign process \
                         (pid {pid}, unit {unit_full}) — refusing to talk to it"
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "cannot verify the CDP port {address}:{port}: {e} \
                         (refusing to talk to an unknown owner)"
                    ));
                }
            }
        }
    }
    if !saw_owner {
        return Err(format!(
            "cannot verify the CDP port {address}:{port}: no owner was resolved"
        ));
    }
    Ok(())
}

/// Why `connect_from_timeout` failed.
#[derive(Debug)]
pub(crate) enum ConnectError {
    /// The connect attempt timed out (or ETIMEDOUT): packets may be dropped.
    Timeout,
    /// Any other error (socket creation, bind, refused, unreachable).
    Other(String),
}

/// Probe whether the unit's network filter is active by trying a TCP
/// connection from `127.0.0.1` to the task address. With the BPF filter in
/// place the packet is dropped, so a timeout is expected. A successful
/// connection means the filter is missing; any other error means the probe
/// itself is inconclusive. Both fail closed.
/// `127.0.0.1` is never in `IPAddressAllow` (task addresses live in
/// `127.64.0.0/10` and the resolver filter refuses `127.0.0.1`), so this
/// probe remains valid.
pub(crate) async fn verify_network_filter(address: Ipv4Addr, port: u16) -> Result<(), String> {
    verify_network_filter_from(
        Ipv4Addr::LOCALHOST,
        address,
        port,
        Duration::from_millis(300),
    )
    .await
}

pub(crate) async fn verify_network_filter_from(
    source: Ipv4Addr,
    address: Ipv4Addr,
    port: u16,
    timeout: Duration,
) -> Result<(), String> {
    network_filter_outcome(connect_from_timeout(source, address, port, timeout).await)
}

pub(crate) fn network_filter_outcome(
    result: Result<TcpStream, ConnectError>,
) -> Result<(), String> {
    match result {
        Ok(_stream) => Err(
            "browser sandbox network filter is not active on this host; refusing to run the \
             browser engine"
                .to_owned(),
        ),
        Err(ConnectError::Timeout) => Ok(()),
        Err(ConnectError::Other(e)) => Err(format!("could not check the network filter: {e}")),
    }
}

// ---------------------------------------------------------------------------
// systemd helpers
// ---------------------------------------------------------------------------

fn parse_systemctl_value(output: &str, key: &str) -> Option<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('\n') {
        if let Some(value) = trimmed.strip_prefix(&format!("{key}=")) {
            return Some(value.trim().to_owned());
        }
        if !trimmed.contains('=') {
            return Some(trimmed.to_owned());
        }
    }
    for line in trimmed.lines() {
        if let Some(value) = line.trim().strip_prefix(&format!("{key}=")) {
            return Some(value.trim().to_owned());
        }
    }
    None
}

struct UnitIdentity {
    main_pid: Option<u32>,
    control_group: Option<String>,
}

fn parse_unit_identity(output: &str) -> UnitIdentity {
    UnitIdentity {
        main_pid: parse_systemctl_value(output, "MainPID")
            .and_then(|raw| raw.parse::<u32>().ok())
            .filter(|&pid| pid != 0),
        control_group: parse_systemctl_value(output, "ControlGroup")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
    }
}

async fn unit_identity(unit_full: &str) -> Option<UnitIdentity> {
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("systemctl")
            .args([
                "show",
                "--property=MainPID",
                "--property=ControlGroup",
                unit_full,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_unit_identity(&String::from_utf8_lossy(&out.stdout)))
}

async fn unit_active_state(unit_full: &str) -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("systemctl")
            .args(["show", "--property=ActiveState", "--value", unit_full])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_systemctl_value(&String::from_utf8_lossy(&out.stdout), "ActiveState")
}

/// Build the diagnostic appended to a CDP connection failure from the unit's
/// `systemctl show` output (`ActiveState`, `Result`, `ExecMainCode`,
/// `ExecMainStatus`). A `None` or not-found unit (`--collect`) means it has
/// already disappeared.
pub(crate) fn engine_stopped_message(show_output: Option<&str>) -> String {
    let Some(output) = show_output else {
        return "engine unit is gone".to_owned();
    };
    if parse_systemctl_value(output, "LoadState").is_some_and(|state| state == "not-found") {
        return "engine unit is gone".to_owned();
    }
    if parse_systemctl_value(output, "ActiveState")
        .is_some_and(|state| matches!(state.as_str(), "active" | "activating"))
    {
        return "engine is still running".to_owned();
    }
    match (
        parse_systemctl_value(output, "Result"),
        parse_systemctl_value(output, "ExecMainCode"),
        parse_systemctl_value(output, "ExecMainStatus"),
    ) {
        (Some(result), Some(_code), Some(status)) => {
            format!("engine stopped: result={result} status={status}")
        }
        _ => "engine unit is gone".to_owned(),
    }
}

/// Read the unit's exit state before stopping it. Returns None when systemctl
/// fails or the transient `--collect` unit is already gone.
pub(crate) async fn unit_exit_state(unit_full: &str) -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("systemctl")
            .args([
                "show",
                "--property=LoadState",
                "--property=ActiveState",
                "--property=Result",
                "--property=ExecMainCode",
                "--property=ExecMainStatus",
                unit_full,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn stop_unit(unit_full: &str) -> bool {
    match tokio::time::timeout(
        STOP_TIMEOUT,
        Command::new("systemctl")
            .args(["stop", unit_full])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await
    {
        Ok(Ok(status)) => status.success(),
        _ => false,
    }
}

fn parse_stale_units(listing: &str) -> Vec<String> {
    let mut units = Vec::new();
    for line in listing.lines() {
        for token in line.split_whitespace() {
            let Some(rest) = token.strip_prefix("huginn-obscura-") else {
                continue;
            };
            let Some(segment) = rest.strip_suffix(".service") else {
                continue;
            };
            if segment.is_empty()
                || segment.len() > 128
                || !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                continue;
            }
            let unit = token.to_owned();
            if !units.contains(&unit) {
                units.push(unit);
            }
            break;
        }
    }
    units
}

/// Stop any leftover `huginn-obscura-*` transient units at worker startup.
/// Best effort: absent systemd means there is nothing to stop.
pub async fn cleanup_stale_units() {
    if !Path::new("/run/systemd/system").is_dir() {
        return;
    }
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("systemctl")
            .args([
                "list-units",
                "--type=service",
                "--all",
                "--no-legend",
                "--plain",
                "huginn-obscura-*.service",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await;
    let Ok(Ok(output)) = output else { return };
    if !output.status.success() {
        return;
    }
    let listing = String::from_utf8_lossy(&output.stdout);
    for unit in parse_stale_units(&listing) {
        let _ = stop_unit(&unit).await;
    }
}

// ---------------------------------------------------------------------------
// Spawn
// ---------------------------------------------------------------------------

/// Pick a free ephemeral port on the task's own loopback address.
async fn ephemeral_port(address: Ipv4Addr) -> Result<u16, String> {
    let listener = TcpListener::bind((address, 0))
        .await
        .map_err(|e| format!("pick ephemeral port on {address}: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("read ephemeral port: {e}"))?
        .port();
    Ok(port)
}

async fn connect_from(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    port: u16,
) -> Result<TcpStream, ConnectError> {
    connect_from_timeout(source, destination, port, Duration::from_millis(500)).await
}

async fn connect_from_timeout(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, ConnectError> {
    let socket =
        TcpSocket::new_v4().map_err(|e| ConnectError::Other(format!("create tcp socket: {e}")))?;
    socket
        .bind(SocketAddr::new(IpAddr::V4(source), 0))
        .map_err(|e| ConnectError::Other(format!("bind source {source}: {e}")))?;
    match tokio::time::timeout(
        timeout,
        socket.connect(SocketAddr::new(IpAddr::V4(destination), port)),
    )
    .await
    {
        Err(_) => Err(ConnectError::Timeout),
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => Err(ConnectError::Timeout),
        Ok(Err(e)) => Err(ConnectError::Other(format!(
            "connect {destination}:{port}: {e}"
        ))),
    }
}

/// Start `obscura serve --host <task-address> --port <ephemeral> --workers 1
/// --max-connections 4` inside a transient systemd unit. `state_dir` widens
/// the install search (see [`ensure_obscura_installed`]). Waits until the
/// task address accepts connections and verifies the listening socket belongs
/// to this unit. Every failure stops the unit and removes the token file.
pub async fn spawn_obscura(opts: ObscuraSpawn, state_dir: &str) -> Result<ObscuraProcess, String> {
    let host = HostEnvironment::current();
    spawn_obscura_in(opts, state_dir, &host).await
}

pub(crate) async fn spawn_obscura_in(
    opts: ObscuraSpawn,
    state_dir: &str,
    host: &HostEnvironment,
) -> Result<ObscuraProcess, String> {
    spawn_obscura_with_launch_timeout(opts, state_dir, host, SYSTEMD_RUN_TIMEOUT).await
}

pub(crate) async fn spawn_obscura_with_launch_timeout(
    opts: ObscuraSpawn,
    state_dir: &str,
    host: &HostEnvironment,
    launch_timeout: Duration,
) -> Result<ObscuraProcess, String> {
    let systemd_run = require_sandbox_support(host)?;
    let resolvers = system_resolvers(&host.resolv_conf)?;
    let unit_short = resolve_unit_short(&opts.task_id)?;
    let bin = ensure_obscura_installed(state_dir)?;
    let engine_dir = bin
        .parent()
        .ok_or_else(|| {
            format!(
                "obscura binary path {} has no parent directory",
                bin.display()
            )
        })?
        .to_path_buf();
    let address = random_task_loopback()?;
    let port = ephemeral_port(address).await?;
    let token = random_cdp_token()?;
    let mut env_file = EnvFile::create(&host.env_parent, &token)?;
    let unit_full = format!("{unit_short}.service");
    // Arm Drop before launching the unit: cancelling the future during
    // startup still stops the transient unit.
    let process = ObscuraProcess {
        unit_short: unit_short.clone(),
        unit_full: unit_full.clone(),
        address,
        port,
        token,
        stopped: false,
    };
    let runtime_max_secs = opts
        .timeout
        .as_secs()
        .max(1)
        .saturating_add(RUNTIME_MAX_MARGIN_SECS);
    let spec = SandboxSpec {
        unit_short: unit_short.clone(),
        engine_dir,
        state_dir: state_dir.to_owned(),
        address,
        port,
        env_file: env_file.path().to_path_buf(),
        max_rss_mb: opts.max_rss_mb,
        runtime_max_secs,
        allow_private_network: opts.allow_private_network,
        resolvers,
    };
    let args = build_launch_plan(&spec);
    let output = tokio::time::timeout(
        launch_timeout,
        Command::new(&systemd_run)
            .args(&args)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output(),
    )
    .await;
    // systemd-run has loaded the environment file by the time it returns;
    // remove the token immediately (and on error paths via Drop as well).
    env_file.cleanup();
    let output = match output {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => {
            process.kill().await;
            return Err(format!("run systemd-run for {unit_short}: {e}"));
        }
        Err(_) => {
            process.kill().await;
            return Err(format!(
                "systemd-run for {unit_short} timed out after {launch_timeout:?}; stopped the \
                 browser unit"
            ));
        }
    };
    if !output.status.success() {
        let message = format!(
            "browser sandbox could not start {unit_short} (systemd-run {}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        process.kill().await;
        return Err(message);
    }

    let deadline = tokio::time::Instant::now() + PORT_READY_TIMEOUT;
    let mut last_state_check = tokio::time::Instant::now();
    loop {
        if connect_from(address, address, port).await.is_ok() {
            let identity = unit_identity(&unit_full).await;
            let main_pid = identity.as_ref().and_then(|identity| identity.main_pid);
            let control_group = identity
                .as_ref()
                .and_then(|identity| identity.control_group.as_deref());
            match verify_port_ownership(address, port, &unit_full, main_pid, control_group) {
                Ok(()) => {
                    if let Err(e) = verify_network_filter(address, port).await {
                        process.kill().await;
                        return Err(e);
                    }
                    return Ok(process);
                }
                Err(e) => {
                    process.kill().await;
                    return Err(e);
                }
            }
        }
        if last_state_check.elapsed() >= STATE_POLL {
            last_state_check = tokio::time::Instant::now();
            if let Some(state) = unit_active_state(&unit_full).await {
                if matches!(state.as_str(), "failed" | "inactive" | "deactivating") {
                    let message = format!(
                        "obscura unit {unit_short} exited during startup (state: {state}); \
                         is the binary compatible with this system?"
                    );
                    process.kill().await;
                    return Err(message);
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let message = format!(
                "obscura did not become ready within {}s",
                PORT_READY_TIMEOUT.as_secs()
            );
            process.kill().await;
            return Err(message);
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

#[cfg(test)]
mod cleanup_tests {
    #[test]
    fn stale_unit_listing_is_strictly_validated() {
        let listing = "\
huginn-obscura-abc123.service loaded active running Obscura ...\n\
huginn-obscura-other.service loaded failed failed ...\n\
huginn-obscura-bad/path.service loaded active running ...\n\
another.service loaded active running ...\n";
        assert_eq!(
            super::parse_stale_units(listing),
            vec![
                "huginn-obscura-abc123.service".to_string(),
                "huginn-obscura-other.service".to_string()
            ]
        );
    }
}
