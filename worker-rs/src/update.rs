// Performs atomic, rollback-safe worker self-updates. The new binary is
// downloaded next to the current one, its SHA-256 is verified against the
// published checksums, then swapped in atomically. The checksums file must
// carry a minisign signature from an embedded release key, and its trusted
// comment must name the requested version. Downgrades are refused unless a
// one-shot local exception matches exactly. If the post-restart health check
// fails, the previous binary is restored. All download hosts (including
// redirect hops) are checked against an allowlist to prevent SSRF.
//
// Rust port of worker/internal/update.
use std::cmp::Ordering;
use std::fmt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use minisign_verify::{PublicKey, Signature};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config;

/// checksums.txt is read with a hard 1 MiB cap.
const CHECKSUMS_MAX_BYTES: usize = 1 << 20;
/// checksums.txt.minisig is read with a hard 64 KiB cap.
const MINISIG_MAX_BYTES: usize = 64 << 10;
const CURRENT_RELEASE_KEY: &str = include_str!("../release-keys/current.pub");
const NEXT_RELEASE_KEY: &str = include_str!("../release-keys/next.pub");
const NO_RELEASE_KEY_MESSAGE: &str =
    "no release signing key is embedded in this worker; updates are refused - see docs/releases.md (worker release signing)";
/// Whole-request timeout for update downloads (mirrors http.Client{Timeout: 5m}).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Staging filename written next to the target binary before the atomic swap.
const NEW_BINARY_NAME: &str = ".huginn-worker.new";

/// Spec describes a single update, as provided by the hub (already validated
/// server-side; re-validated here).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    pub binary_url: String,
    pub checksums_url: String,
    pub asset_name: String,
    pub version: String,
    pub binary_path: String,
}

/// Injectable restart/health hooks (Go: func(ctx) error).
pub type Hook = Arc<dyn Fn() -> BoxFuture<'static, Result<(), String>> + Send + Sync>;

#[derive(Debug)]
pub enum Error {
    /// SSRF-blocked download host (Go: ErrHostNotAllowed).
    HostNotAllowed(String),
    Msg(String),
}

impl Error {
    #[allow(dead_code)] // used by callers distinguishing error kinds
    pub fn is_host_not_allowed(&self) -> bool {
        matches!(self, Error::HostNotAllowed(_))
    }

    fn msg(message: impl Into<String>) -> Self {
        Error::Msg(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::HostNotAllowed(detail) => write!(f, "download host not in allowlist: {detail}"),
            Error::Msg(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Error {}

/// Updater applies updates. Restart and health check are injectable for tests.
pub struct Updater {
    http: reqwest::Client,
    allowed_domains: Vec<String>,
    restart: Option<Hook>,
    health: Option<Hook>,
    release_keys: Result<Vec<PublicKey>, String>,
    current_version: String,
    state_path: Option<PathBuf>,
}

impl Updater {
    /// NewUpdater builds an Updater whose HTTP client validates every redirect
    /// hop against the allowlist.
    pub fn new(allowed_domains: Vec<String>, restart: Option<Hook>, health: Option<Hook>) -> Self {
        Self::try_new(allowed_domains, restart, health, None).expect("build update HTTP client")
    }

    /// Like new, with an optional CA certificate for a hub behind a private CA.
    pub fn try_new(
        allowed_domains: Vec<String>,
        restart: Option<Hook>,
        health: Option<Hook>,
        ca_cert_path: Option<&str>,
    ) -> Result<Self, Error> {
        Ok(Self {
            http: validating_client(&allowed_domains, ca_cert_path)?,
            allowed_domains,
            restart,
            health,
            release_keys: embedded_release_keys(),
            current_version: config::VERSION.to_string(),
            state_path: None,
        })
    }

    /// Alternate constructor mirroring Go's struct literal override of the
    /// HTTP client (used by tests).
    #[allow(dead_code)] // parity with Go's struct-literal HTTP override (tests)
    pub fn with_http(
        http: reqwest::Client,
        allowed_domains: Vec<String>,
        restart: Option<Hook>,
        health: Option<Hook>,
    ) -> Self {
        Self {
            http,
            allowed_domains,
            restart,
            health,
            release_keys: embedded_release_keys(),
            current_version: config::VERSION.to_string(),
            state_path: None,
        }
    }

    /// Sets the local state file used to read and clear a downgrade exception.
    pub fn with_state_path(mut self, path: PathBuf) -> Self {
        self.state_path = Some(path);
        self
    }

    #[cfg(test)]
    fn with_http_test_settings(
        http: reqwest::Client,
        allowed_domains: Vec<String>,
        restart: Option<Hook>,
        health: Option<Hook>,
        keys: Vec<PublicKey>,
        current_version: &str,
        state_path: Option<PathBuf>,
    ) -> Self {
        Self {
            http,
            allowed_domains,
            restart,
            health,
            release_keys: Ok(keys),
            current_version: current_version.to_string(),
            state_path,
        }
    }

    #[cfg(test)]
    fn try_new_test_settings(
        allowed_domains: Vec<String>,
        restart: Option<Hook>,
        health: Option<Hook>,
        ca_cert_path: Option<&str>,
        keys: Vec<PublicKey>,
        current_version: &str,
        state_path: Option<PathBuf>,
    ) -> Result<Self, Error> {
        Ok(Self {
            http: validating_client(&allowed_domains, ca_cert_path)?,
            allowed_domains,
            restart,
            health,
            release_keys: Ok(keys),
            current_version: current_version.to_string(),
            state_path,
        })
    }

    /// Apply runs the full update with rollback on failure.
    pub async fn apply(&self, spec: Spec) -> Result<(), Error> {
        validate_url(&spec.binary_url, &self.allowed_domains)?;
        validate_url(&spec.checksums_url, &self.allowed_domains)?;

        let downgrade_exception = self.check_version(&spec.version)?;

        let (checksums, signature) = match self.fetch_signed_checksums(&spec.checksums_url).await {
            Ok(value) => value,
            Err(Error::HostNotAllowed(h)) => return Err(Error::HostNotAllowed(h)),
            Err(Error::Msg(m)) => return Err(Error::msg(format!("release signature: {m}"))),
        };
        let comment = signature.trusted_comment();
        let tag = comment
            .strip_prefix("huginn-worker version=")
            .ok_or_else(|| {
                Error::msg(format!(
                    "release trusted comment must be 'huginn-worker version=<tag>', got {comment:?}"
                ))
            })?;
        if tag != spec.version {
            return Err(Error::msg(format!(
                "release signature is for version {tag:?}, requested {:?}",
                spec.version
            )));
        }
        let expected = expected_checksum_from(&checksums, &spec.asset_name)?;

        let binary_path = PathBuf::from(&spec.binary_path);
        let dir = binary_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp = dir.join(NEW_BINARY_NAME);
        let _ = tokio::fs::remove_file(&tmp).await; // create_new is exclusive
        if let Err(e) = self.download(&spec.binary_url, &tmp).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(match e {
                Error::HostNotAllowed(_) => e,
                Error::Msg(m) => Error::msg(format!("download: {m}")),
            });
        }

        let result = self.swap_and_verify(&spec, &tmp, &expected).await;
        // Mirror Go's `defer os.Remove(tmp)` — a no-op once the file has been
        // renamed into place (or never existed on failure paths).
        let _ = tokio::fs::remove_file(&tmp).await;
        result?;
        if downgrade_exception {
            if let Err(e) = self.clear_allow_downgrade_to(&spec.version) {
                eprintln!(
                    "huginn-worker: warning: update installed but failed to clear the downgrade exception for {}: {e}; run `huginn-worker set-allow-downgrade-to --clear` to clear it",
                    spec.version
                );
            }
        }
        Ok(())
    }

    fn check_version(&self, requested_raw: &str) -> Result<bool, Error> {
        let current = parse_worker_version(&self.current_version)
            .map_err(|e| Error::msg(format!("cannot read current worker version: {e}")))?;
        let requested = parse_worker_version(requested_raw)
            .map_err(|e| Error::msg(format!("cannot read requested version: {e}")))?;
        if requested.cmp_precedence(&current) != Ordering::Less {
            return Ok(false);
        }
        let exception = self
            .state_path
            .as_ref()
            .and_then(|path| config::load(path).ok())
            .and_then(|state| state.allow_downgrade_to);
        if exception.as_deref() == Some(requested_raw) {
            return Ok(true);
        }
        Err(Error::msg(format!(
            "refusing downgrade from {} to {}; use `huginn-worker set-allow-downgrade-to {} --state-dir ...` on the host if intended",
            self.current_version, requested_raw, requested_raw
        )))
    }

    fn clear_allow_downgrade_to(&self, version: &str) -> Result<(), Error> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        config::with_state_lock(path, true, |state| {
            if state.allow_downgrade_to.as_deref() == Some(version) {
                state.allow_downgrade_to = None;
                Ok(((), true))
            } else {
                Ok(((), false))
            }
        })
        .map(|_| ())
        .map_err(|e| Error::msg(format!("clear allow_downgrade_to: {e}")))
    }

    async fn swap_and_verify(&self, spec: &Spec, tmp: &Path, expected: &str) -> Result<(), Error> {
        let sum = file_sha256(tmp)
            .await
            .map_err(|e| Error::msg(e.to_string()))?;
        if !constant_time_eq(sum.as_bytes(), expected.as_bytes()) {
            return Err(Error::msg(format!(
                "checksum mismatch: got {sum} want {expected}"
            )));
        }
        // The staged file must be an executable image, not a script: on Unix
        // the worker is a static ELF binary, and a shell script that merely
        // answers the health check would otherwise be installed as the
        // root-privileged worker. (The checksum already pins the bytes; this
        // is the second, independent gate.)
        #[cfg(unix)]
        verify_elf_image(tmp).await?;
        // On Unix the staged file needs the executable bit; on Windows
        // executability is not a permission bit.
        #[cfg(unix)]
        tokio::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o755))
            .await
            .map_err(|e| Error::msg(e.to_string()))?;

        let binary_path = PathBuf::from(&spec.binary_path);
        // Keep a backup of the current binary for rollback — never write
        // through a pre-placed symlink at that path.
        let backup = PathBuf::from(format!("{}.bak", spec.binary_path));
        if tokio::fs::symlink_metadata(&backup)
            .await
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(Error::msg("backup path is a symlink; refusing"));
        }
        // Windows: a running image can be RENAMED but not replaced in place
        // (the swap rename would have to delete the locked target first),
        // so move the current binary out of the way — that doubles as the
        // backup. If the move fails (unexpected), fall back to a copy.
        #[cfg(windows)]
        let moved_old = tokio::fs::rename(&binary_path, &backup).await.is_ok();
        #[cfg(windows)]
        if !moved_old {
            copy_file(&binary_path, &backup)
                .await
                .map_err(|e| Error::msg(format!("backup current binary: {e}")))?;
        }
        #[cfg(unix)]
        copy_file(&binary_path, &backup)
            .await
            .map_err(|e| Error::msg(format!("backup current binary: {e}")))?;

        if let Err(e) = tokio::fs::rename(&tmp, &binary_path).await {
            // On Windows the move-away above can leave the target path
            // missing — put the old binary back before failing.
            #[cfg(windows)]
            if moved_old {
                let _ = tokio::fs::rename(&backup, &binary_path).await;
            }
            return Err(Error::msg(format!("atomic swap: {e}")));
        }

        if let Err(e) = self.restart_and_health().await {
            // Roll back to the previous binary and restart again.
            if let Err(rb) = tokio::fs::rename(&backup, &binary_path).await {
                return Err(Error::msg(format!(
                    "update failed ({e}) and rollback failed: {rb}"
                )));
            }
            if let Some(restart) = &self.restart {
                let _ = restart().await;
            }
            return Err(Error::msg(format!(
                "update health check failed, rolled back: {e}"
            )));
        }

        // On Windows with a moved-out old image, this .bak may still be the
        // running image (deleting a live exe fails) — best-effort removal,
        // it disappears after the service restarts onto the new binary.
        let _ = tokio::fs::remove_file(&backup).await;
        Ok(())
    }

    async fn restart_and_health(&self) -> Result<(), String> {
        if let Some(restart) = &self.restart {
            restart().await?;
        }
        if let Some(health) = &self.health {
            return health().await;
        }
        Ok(())
    }

    async fn fetch_signed_checksums(&self, url: &str) -> Result<(Vec<u8>, Signature), Error> {
        let keys = match &self.release_keys {
            Ok(keys) if keys.is_empty() => return Err(Error::msg(NO_RELEASE_KEY_MESSAGE)),
            Ok(keys) => keys,
            Err(e) => return Err(Error::msg(format!("{e}; {NO_RELEASE_KEY_MESSAGE}"))),
        };
        let sig_url = minisig_url(url, &self.allowed_domains)?;
        let checksums = self.get_capped(url, CHECKSUMS_MAX_BYTES).await?;
        let sig_bytes = self.get_capped(&sig_url, MINISIG_MAX_BYTES).await?;
        let sig_text = std::str::from_utf8(&sig_bytes)
            .map_err(|e| Error::msg(format!("signature is not UTF-8: {e}")))?;
        let signature = Signature::decode(sig_text)
            .map_err(|e| Error::msg(format!("decode {sig_url}: {e}")))?;
        let mut last_error = None;
        for key in keys {
            match key.verify(&checksums, &signature, false) {
                Ok(()) => return Ok((checksums, signature)),
                Err(e) => last_error = Some(e),
            }
        }
        Err(Error::msg(format!(
            "no embedded release key verifies {}: {}",
            sig_url,
            last_error.map(|e| e.to_string()).unwrap_or_default()
        )))
    }

    /// Upper bound for a downloaded worker binary — a hostile/compromised
    /// release host could otherwise stream gigabytes and fill the disk (the
    /// checksum is only verified after the download completes).
    const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

    async fn download(&self, raw_url: &str, dest: &Path) -> Result<(), Error> {
        let mut resp = self.open(raw_url).await?;
        if let Some(len) = resp.content_length() {
            if len > Self::MAX_BINARY_BYTES {
                return Err(Error::msg("download too large (content-length)"));
            }
        }
        // create_new (O_EXCL): never write through a pre-placed symlink, and
        // never silently truncate an existing file we did not create.
        // 0600 on Unix; inherited ACLs on Windows.
        #[cfg(unix)]
        let mut out = tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dest)
            .await
            .map_err(|e| Error::msg(e.to_string()))?;
        #[cfg(windows)]
        let mut out = tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(dest)
            .await
            .map_err(|e| Error::msg(e.to_string()))?;
        let mut written: u64 = 0;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    written += chunk.len() as u64;
                    if written > Self::MAX_BINARY_BYTES {
                        let _ = tokio::fs::remove_file(dest).await;
                        return Err(Error::msg("download too large"));
                    }
                    out.write_all(&chunk)
                        .await
                        .map_err(|e| Error::msg(e.to_string()))?;
                }
                Ok(None) => break,
                Err(e) => return Err(map_reqwest(e)),
            }
        }
        out.flush().await.map_err(|e| Error::msg(e.to_string()))?;
        Ok(())
    }

    async fn open(&self, raw_url: &str) -> Result<reqwest::Response, Error> {
        validate_url(raw_url, &self.allowed_domains)?;
        let resp = self.http.get(raw_url).send().await.map_err(map_reqwest)?;
        if resp.status().as_u16() != 200 {
            return Err(Error::msg(format!(
                "GET {raw_url}: status {}",
                resp.status().as_u16()
            )));
        }
        Ok(resp)
    }

    async fn get_capped(&self, raw_url: &str, cap: usize) -> Result<Vec<u8>, Error> {
        let mut resp = self.open(raw_url).await?;
        read_capped(&mut resp, cap)
            .await
            .map_err(|e| Error::msg(e.to_string()))
    }
}

/// Allowlisted download used by the browser module: the E2E test fetches
/// the Obscura release tarball and the `browser_install` task handler
/// downloads the pinned engine. Every redirect hop is validated against
/// `allowed`, exactly like the updater's own downloads.
#[cfg(target_os = "linux")]
pub(crate) async fn download_bytes(
    url: &str,
    allowed: &[String],
    cap: usize,
) -> Result<Vec<u8>, Error> {
    let updater = Updater::new(allowed.to_vec(), None, None);
    let mut resp = updater.open(url).await?;
    read_capped(&mut resp, cap)
        .await
        .map_err(|e| Error::msg(e.to_string()))
}

/// ValidateURL checks scheme and host against the allowlist.
pub fn validate_url(raw: &str, allowed: &[String]) -> Result<(), Error> {
    let parsed = reqwest::Url::parse(raw).map_err(|e| Error::msg(e.to_string()))?;
    validate_host(&parsed, allowed)
}

fn minisig_url(raw: &str, allowed: &[String]) -> Result<String, Error> {
    let mut url = reqwest::Url::parse(raw).map_err(|e| Error::msg(e.to_string()))?;
    let path = format!("{}.minisig", url.path());
    url.set_path(&path);
    validate_host(&url, allowed)?;
    Ok(url.to_string())
}

fn parse_release_key_file(contents: &str, name: &str) -> Result<Option<PublicKey>, String> {
    let lines: Vec<&str> = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if lines.is_empty() {
        return Ok(None);
    }
    let key_b64 = match lines.as_slice() {
        [only] if !only.starts_with("untrusted comment:") => *only,
        [comment, encoded] if comment.starts_with("untrusted comment:") => *encoded,
        _ => {
            return Err(format!(
                "invalid minisign public key file {name}: expected an optional untrusted comment line and one base64 key"
            ))
        }
    };
    PublicKey::from_base64(key_b64)
        .map(Some)
        .map_err(|e| format!("invalid minisign public key in {name}: {e}"))
}

fn embedded_release_keys() -> Result<Vec<PublicKey>, String> {
    let mut keys = Vec::new();
    if let Some(key) = parse_release_key_file(CURRENT_RELEASE_KEY, "release-keys/current.pub")? {
        keys.push(key);
    }
    if let Some(key) = parse_release_key_file(NEXT_RELEASE_KEY, "release-keys/next.pub")? {
        keys.push(key);
    }
    Ok(keys)
}

pub(crate) fn parse_worker_version(raw: &str) -> Result<semver::Version, String> {
    let without_v = raw.strip_prefix('v').unwrap_or(raw);
    semver::Version::parse(without_v).map_err(|e| format!("invalid version {raw:?}: {e}"))
}

pub(crate) fn normalize_downgrade_version(raw: &str) -> Result<String, String> {
    let version = parse_worker_version(raw)?;
    if !version.pre.is_empty() || !version.build.is_empty() {
        return Err(format!(
            "invalid version {raw:?}: expected vX.Y.Z; pre-release and build metadata are not supported"
        ));
    }
    Ok(format!(
        "v{}.{}.{}",
        version.major, version.minor, version.patch
    ))
}

fn expected_checksum_from(data: &[u8], asset: &str) -> Result<String, Error> {
    for line in String::from_utf8_lossy(data).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 2 {
            continue;
        }
        // sha256sum format: "<hash>  <filename>"; match on basename.
        if base_name(fields[1]) == asset {
            return Ok(fields[0].to_lowercase());
        }
    }
    Err(Error::msg(format!("no checksum entry for {asset:?}")))
}

fn validate_host(url: &reqwest::Url, allowed: &[String]) -> Result<(), Error> {
    if url.scheme() != "https" {
        return Err(Error::HostNotAllowed(format!(
            "scheme {:?} must be https",
            url.scheme()
        )));
    }
    let host = url.host_str().unwrap_or_default().to_lowercase();
    for a in allowed {
        if host == a.to_lowercase() {
            return Ok(());
        }
    }
    Err(Error::HostNotAllowed(format!("{host:?}")))
}

/// Recovers the SSRF cause from a reqwest error chain: the redirect policy
/// rejects disallowed hops with our `Error`, which reqwest wraps; surfacing it
/// keeps `errors.Is(err, ErrHostNotAllowed)` parity with Go.
fn map_reqwest(e: reqwest::Error) -> Error {
    let mut cur = std::error::Error::source(&e);
    while let Some(err) = cur {
        if let Some(inner) = err.downcast_ref::<Error>() {
            match inner {
                Error::HostNotAllowed(h) => return Error::HostNotAllowed(h.clone()),
                Error::Msg(m) => return Error::Msg(m.clone()),
            }
        }
        cur = err.source();
    }
    Error::Msg(e.to_string())
}

fn validating_client(
    allowed: &[String],
    ca_cert_path: Option<&str>,
) -> Result<reqwest::Client, Error> {
    let allowed: Arc<[String]> = allowed.iter().cloned().collect();
    let mut builder = reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .redirect(reqwest::redirect::Policy::custom(
            move |attempt| match validate_host(attempt.url(), &allowed) {
                Ok(()) => attempt.follow(),
                Err(err) => attempt.error(err),
            },
        ));
    if let Some(path) = ca_cert_path {
        let pem = std::fs::read(path)
            .map_err(|e| Error::msg(format!("read hub CA certificate {path}: {e}")))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| Error::msg(format!("invalid hub CA certificate {path}: {e}")))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|e| Error::msg(format!("build update HTTP client: {e}")))
}

async fn read_capped(resp: &mut reqwest::Response, cap: usize) -> Result<Vec<u8>, reqwest::Error> {
    let mut buf = Vec::new();
    while buf.len() < cap {
        match resp.chunk().await? {
            Some(chunk) => {
                let space = cap - buf.len();
                if chunk.len() > space {
                    buf.extend_from_slice(&chunk[..space]);
                    break; // cap reached — stop reading, like io.LimitReader
                }
                buf.extend_from_slice(&chunk);
            }
            None => break,
        }
    }
    Ok(buf)
}

async fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Unix only: the staged update must be an ELF image. The worker binary is
/// a static ELF executable — a shell script (or any other non-ELF file)
/// would be executed with the worker's privileges, so it is refused before
/// the atomic swap.
#[cfg(unix)]
async fn verify_elf_image(path: &Path) -> Result<(), Error> {
    use tokio::io::AsyncReadExt as _;
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| Error::msg(format!("open staged binary: {e}")))?;
    let mut magic = [0u8; 4];
    let n = file
        .read(&mut magic)
        .await
        .map_err(|e| Error::msg(format!("read staged binary: {e}")))?;
    if n != 4 || &magic != b"\x7fELF" {
        return Err(Error::msg(
            "staged binary is not an ELF executable — refusing to install it as the worker",
        ));
    }
    Ok(())
}

async fn copy_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut input = tokio::fs::File::open(src).await?;
    // 0755 on Unix (the backup keeps being executable); inherited ACLs on
    // Windows. O_NOFOLLOW: the destination must be a regular file — a
    // pre-placed symlink is refused instead of being written through.
    #[cfg(unix)]
    let mut out = tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
        .await?;
    #[cfg(windows)]
    let mut out = tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(dst)
        .await?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).await?;
    }
    out.flush().await?;
    Ok(())
}

/// Constant-time byte comparison (Go: subtle.ConstantTimeCompare != 1).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Mirrors Go's filepath.Base for sha256sum filename matching.
fn base_name(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let stripped = path.trim_end_matches('/');
    if stripped.is_empty() {
        return "/".to_string();
    }
    match stripped.rfind('/') {
        Some(i) => stripped[i + 1..].to_string(),
        None => stripped.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::testutil::temp_dir;
    use std::collections::HashMap;

    const ASSET_NAME: &str = "huginn-worker-linux-amd64";

    // --- minimal local HTTPS server (Go: httptest.NewTLSServer) ---

    struct TestTlsServer {
        url: String,
        pem: String,
        handle: tokio::task::JoinHandle<()>,
        requests: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl TestTlsServer {
        fn url(&self) -> &str {
            &self.url
        }

        fn localhost_url(&self) -> String {
            self.url.replacen("127.0.0.1", "localhost", 1)
        }

        fn requested_paths(&self) -> Vec<String> {
            self.requests.lock().expect("requests").clone()
        }
    }

    impl Drop for TestTlsServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    fn http_ok(body: &[u8]) -> Vec<u8> {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(body);
        resp
    }

    fn http_redirect(location: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    }

    async fn spawn_tls_server(routes: HashMap<String, Vec<u8>>) -> TestTlsServer {
        use tokio::net::TcpListener;
        use tokio_rustls::rustls::crypto::ring;
        use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("self-signed cert");
        let cert_pem = certified.cert.pem();
        let cert = certified.cert.der().clone();
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let provider = Arc::new(ring::default_provider());
        let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol version")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cert");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server_requests = requests.clone();
        let handle = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => return,
                };
                let acceptor = acceptor.clone();
                let routes = routes.clone();
                let requests = server_requests.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut tls = match acceptor.accept(stream).await {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    requests.lock().expect("requests").push(path.clone());
                    if let Some(response) = routes.get(&path) {
                        let _ = tls.write_all(response).await;
                    } else {
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });
        TestTlsServer {
            url: format!("https://127.0.0.1:{port}"),
            pem: cert_pem,
            handle,
            requests,
        }
    }

    // --- test helpers (mirroring update_test.go) ---

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    /// A staged update must be an ELF image on Unix — the tests use a
    /// payload that starts with the ELF magic.
    fn elf_bytes(payload: &[u8]) -> Vec<u8> {
        let mut out = b"\x7fELF".to_vec();
        out.extend_from_slice(payload);
        out
    }

    async fn write_current_binary(dir: &Path) -> String {
        let path = dir.join("huginn-worker");
        tokio::fs::write(&path, b"OLD-BINARY").await.expect("write");
        path.to_string_lossy().into_owned()
    }

    fn ok_health() -> Option<Hook> {
        Some(Arc::new(|| {
            Box::pin(async { Ok(()) }) as BoxFuture<'static, Result<(), String>>
        }))
    }

    fn failing_health() -> Option<Hook> {
        Some(Arc::new(|| {
            Box::pin(async { Err("new binary is unhealthy".to_string()) })
                as BoxFuture<'static, Result<(), String>>
        }))
    }

    fn test_http_client() -> reqwest::Client {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(DOWNLOAD_TIMEOUT)
            .build()
            .expect("client")
    }

    fn test_updater(
        keys: Vec<PublicKey>,
        current_version: &str,
        state_path: Option<PathBuf>,
    ) -> Updater {
        Updater::with_http_test_settings(
            test_http_client(),
            vec!["127.0.0.1".to_string()],
            None,
            ok_health(),
            keys,
            current_version,
            state_path,
        )
    }

    struct TestSigner {
        keypair: minisign::KeyPair,
        public_key: PublicKey,
    }

    impl TestSigner {
        fn new() -> Self {
            let keypair =
                minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                    .expect("generate test keypair");
            let pk_box = keypair.pk.to_box().expect("public key box").to_string();
            let public_key = parse_release_key_file(&pk_box, "test key")
                .expect("parse test public key")
                .expect("test public key present");
            Self {
                keypair,
                public_key,
            }
        }

        fn sign(&self, data: &[u8], version: &str) -> String {
            self.sign_with_comment(data, &format!("huginn-worker version={version}"))
        }

        fn sign_with_comment(&self, data: &[u8], comment: &str) -> String {
            minisign::sign(
                Some(&self.keypair.pk),
                &self.keypair.sk,
                std::io::Cursor::new(data),
                Some(comment),
                None,
            )
            .expect("sign test data")
            .into_string()
        }
    }

    fn release_routes(
        binary: &[u8],
        checksum: &str,
        signer: &TestSigner,
        version: &str,
    ) -> HashMap<String, Vec<u8>> {
        let mut routes = HashMap::new();
        routes.insert("/bin".to_string(), http_ok(binary));
        let checksums = format!("{checksum}  {ASSET_NAME}\n");
        routes.insert("/checksums.txt".to_string(), http_ok(checksums.as_bytes()));
        routes.insert(
            "/checksums.txt.minisig".to_string(),
            http_ok(signer.sign(checksums.as_bytes(), version).as_bytes()),
        );
        routes
    }

    async fn release_server(
        binary: &[u8],
        checksum: &str,
        signer: &TestSigner,
        version: &str,
    ) -> TestTlsServer {
        spawn_tls_server(release_routes(binary, checksum, signer, version)).await
    }

    fn spec_for(server: &TestTlsServer, path: &str, version: &str) -> Spec {
        Spec {
            binary_url: format!("{}/bin", server.url()),
            checksums_url: format!("{}/checksums.txt", server.url()),
            asset_name: ASSET_NAME.to_string(),
            version: version.to_string(),
            binary_path: path.to_string(),
        }
    }

    async fn refused_apply(
        label: &str,
        server: &TestTlsServer,
        keys: Vec<PublicKey>,
        current_version: &str,
        requested: &str,
    ) -> String {
        let dir = temp_dir(label);
        let path = write_current_binary(&dir).await;
        let updater = test_updater(keys, current_version, None);
        let err = updater
            .apply(spec_for(server, &path, requested))
            .await
            .expect_err("update must be refused");
        let got = tokio::fs::read(&path).await.expect("read binary");
        assert_eq!(got, b"OLD-BINARY", "{label}: old binary must be untouched");
        assert!(
            !dir.join(NEW_BINARY_NAME).exists(),
            "{label}: a refused update must leave no staged file"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
        err.to_string()
    }

    fn save_state_with_downgrade(path: &Path, allow_downgrade_to: Option<&str>) {
        crate::config::save(
            path,
            &crate::config::State {
                hub_url: "https://hub.invalid".into(),
                worker_id: "w1".into(),
                worker_secret: "s1".into(),
                allow_downgrade_to: allow_downgrade_to.map(str::to_string),
                ..Default::default()
            },
        )
        .expect("save state");
    }

    fn chain_contains(err: &(dyn std::error::Error + 'static), needle: &str) -> bool {
        let mut current = Some(err);
        while let Some(e) = current {
            if e.to_string().contains(needle) {
                return true;
            }
            current = e.source();
        }
        false
    }

    #[tokio::test]
    async fn test_apply_refuses_an_update_without_a_release_key() {
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let signer = TestSigner::new();
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3").await;

        let err = refused_apply("update-no-key", &server, Vec::new(), "v1.0.0", "v1.2.3").await;
        assert!(err.contains("docs/releases.md"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded without a release key"
        );
    }

    #[tokio::test]
    async fn test_apply_success_swaps_binary() {
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let signer = TestSigner::new();
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3").await;

        let dir = temp_dir("update-success");
        let path = write_current_binary(&dir).await;
        let updater = test_updater(vec![signer.public_key.clone()], "v1.0.0", None);

        updater
            .apply(spec_for(&server, &path, "v1.2.3"))
            .await
            .expect("Apply");

        let got = tokio::fs::read(&path).await.expect("read swapped binary");
        assert_eq!(got, new_bin, "binary content should be swapped");
        assert!(
            !Path::new(&format!("{path}.bak")).exists(),
            "backup file should be removed on success"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_apply_trusts_the_hub_ca_cert_path() {
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let signer = TestSigner::new();
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3").await;
        let dir = temp_dir("update-ca");
        let ca_path = dir.join("hub-ca.crt");
        std::fs::write(&ca_path, server.pem.as_bytes()).expect("write CA");
        let path = write_current_binary(&dir).await;
        let base = server.localhost_url();
        let spec = Spec {
            binary_url: format!("{base}/bin"),
            checksums_url: format!("{base}/checksums.txt"),
            asset_name: ASSET_NAME.to_string(),
            version: "v1.2.3".to_string(),
            binary_path: path.clone(),
        };
        let updater = Updater::try_new_test_settings(
            vec!["localhost".to_string()],
            None,
            ok_health(),
            Some(ca_path.to_str().expect("ca path")),
            vec![signer.public_key.clone()],
            "v1.0.0",
            None,
        )
        .expect("updater with hub CA");
        updater
            .apply(spec)
            .await
            .expect("apply must trust the CA from ca_cert_path");
        let got = tokio::fs::read(&path).await.expect("read swapped binary");
        assert_eq!(got, new_bin, "binary content should be swapped");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    /// A non-ELF payload (a shell script that would happily answer the
    /// health check) is refused even when its checksum matches: the
    /// worker binary must be an executable image, not a script.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_refuses_a_non_elf_payload() {
        let script = b"#!/bin/sh\necho 'huginn-worker dev ok'\n".to_vec();
        let signer = TestSigner::new();
        let server = release_server(&script, &sha256_hex(&script), &signer, "v1.2.3").await;

        let dir = temp_dir("update-script");
        let path = write_current_binary(&dir).await;
        let updater = test_updater(vec![signer.public_key.clone()], "v1.0.0", None);

        let err = updater
            .apply(spec_for(&server, &path, "v1.2.3"))
            .await
            .expect_err("a script must not be installed as the worker");
        assert!(err.to_string().contains("not an ELF"), "err: {err}");

        let got = tokio::fs::read(&path).await.expect("read binary");
        assert_eq!(got, b"OLD-BINARY", "old binary must be untouched");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_apply_checksum_mismatch_keeps_old_binary() {
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        // Bad checksum on purpose.
        let signer = TestSigner::new();
        let server = release_server(&new_bin, &sha256_hex(b"WRONG"), &signer, "v1.2.3").await;

        let dir = temp_dir("update-checksum");
        let path = write_current_binary(&dir).await;
        let updater = test_updater(vec![signer.public_key.clone()], "v1.0.0", None);

        let err = updater
            .apply(spec_for(&server, &path, "v1.2.3"))
            .await
            .expect_err("expected checksum mismatch error");
        assert!(err.to_string().contains("checksum mismatch"), "err: {err}");

        let got = tokio::fs::read(&path).await.expect("read binary");
        assert_eq!(
            got, b"OLD-BINARY",
            "old binary should be untouched on checksum failure"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_apply_rolls_back_on_health_failure() {
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let signer = TestSigner::new();
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3").await;

        let dir = temp_dir("update-rollback");
        let path = write_current_binary(&dir).await;
        let updater = Updater::with_http_test_settings(
            test_http_client(),
            vec!["127.0.0.1".to_string()],
            None,
            failing_health(),
            vec![signer.public_key.clone()],
            "v1.0.0",
            None,
        );

        let err = updater
            .apply(spec_for(&server, &path, "v1.2.3"))
            .await
            .expect_err("expected health-check failure error");
        assert!(err.to_string().contains("rolled back"), "err: {err}");

        let got = tokio::fs::read(&path).await.expect("read binary");
        assert_eq!(
            got, b"OLD-BINARY",
            "binary should be rolled back to old content, got {got:?}"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_apply_rejects_disallowed_host() {
        let updater = Updater::new(vec!["github.com".to_string()], None, None);
        let err = updater
            .apply(Spec {
                binary_url: "https://evil.example.com/bin".into(),
                checksums_url: "https://github.com/x/checksums.txt".into(),
                asset_name: ASSET_NAME.into(),
                version: String::new(),
                binary_path: "/tmp/whatever".into(),
            })
            .await
            .expect_err("expected ErrHostNotAllowed");
        assert!(
            err.is_host_not_allowed(),
            "expected ErrHostNotAllowed, got {err}"
        );
    }

    #[test]
    fn test_validate_url() {
        let allowed = vec!["github.com".to_string()];
        assert!(
            validate_url("https://github.com/x", &allowed).is_ok(),
            "github.com should be allowed"
        );
        assert!(
            validate_url("http://github.com/x", &allowed).is_err(),
            "http should be rejected"
        );
        assert!(
            validate_url("https://evil.com/x", &allowed).is_err(),
            "evil.com should be rejected"
        );
    }

    #[tokio::test]
    async fn test_apply_rejects_disallowed_redirect_hop() {
        // Extra parity coverage (contract: allowlist is enforced on EVERY
        // redirect hop): /redir redirects to a non-allowlisted host.
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let signer = TestSigner::new();
        let mut routes = release_routes(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3");
        routes.insert(
            "/redir".to_string(),
            http_redirect("https://evil.example.com/bin"),
        );
        let server = spawn_tls_server(routes).await;

        // Client WITH the production redirect policy (like Updater::new builds),
        // but accepting the test server's self-signed certificate.
        let allowed = vec!["127.0.0.1".to_string()];
        let policy_allowed = allowed.clone();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(DOWNLOAD_TIMEOUT)
            .redirect(reqwest::redirect::Policy::custom(
                move |attempt| match validate_host(attempt.url(), &policy_allowed) {
                    Ok(()) => attempt.follow(),
                    Err(err) => attempt.error(err),
                },
            ))
            .build()
            .expect("client");
        let updater = Updater::with_http_test_settings(
            client,
            allowed,
            None,
            ok_health(),
            vec![signer.public_key.clone()],
            "v1.0.0",
            None,
        );

        let dir = temp_dir("update-redirect");
        let path = write_current_binary(&dir).await;
        let spec = Spec {
            binary_url: format!("{}/redir", server.url()),
            checksums_url: format!("{}/checksums.txt", server.url()),
            asset_name: ASSET_NAME.to_string(),
            version: "v1.2.3".to_string(),
            binary_path: path.clone(),
        };
        let err = updater
            .apply(spec)
            .await
            .expect_err("redirect must be blocked");
        assert!(
            chain_contains(&err, "not in allowlist"),
            "expected host-not-allowed error, got {err:?}"
        );
        let got = tokio::fs::read(&path).await.expect("read binary");
        assert_eq!(got, b"OLD-BINARY", "binary must be untouched");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_apply_accepts_signatures_from_current_and_next_keys() {
        let first = TestSigner::new();
        let second = TestSigner::new();
        let keys = vec![first.public_key.clone(), second.public_key.clone()];
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let checksum = sha256_hex(&new_bin);

        for (label, signer) in [("current", &first), ("next", &second)] {
            let server = release_server(&new_bin, &checksum, signer, "v1.2.3").await;
            let dir = temp_dir(&format!("update-key-{label}"));
            let path = write_current_binary(&dir).await;
            let updater = test_updater(keys.clone(), "v1.0.0", None);
            updater
                .apply(spec_for(&server, &path, "v1.2.3"))
                .await
                .unwrap_or_else(|e| panic!("{label} key signature must be accepted: {e}"));
            let got = tokio::fs::read(&path).await.expect("read swapped binary");
            assert_eq!(got, new_bin, "{label}: binary content should be swapped");
            let _ = tokio::fs::remove_dir_all(&dir).await;
        }
    }

    #[tokio::test]
    async fn test_apply_refuses_missing_signature_without_downloading_binary() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let mut routes = release_routes(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3");
        routes.remove("/checksums.txt.minisig");
        let server = spawn_tls_server(routes).await;

        let err = refused_apply(
            "signature-absent",
            &server,
            vec![signer.public_key.clone()],
            "v1.0.0",
            "v1.2.3",
        )
        .await;
        assert!(err.contains("release signature"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded when the signature is missing"
        );
    }

    #[tokio::test]
    async fn test_apply_refuses_false_signature_without_downloading_binary() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let mut routes = release_routes(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3");
        routes.insert(
            "/checksums.txt.minisig".to_string(),
            http_ok(signer.sign(b"different data", "v1.2.3").as_bytes()),
        );
        let server = spawn_tls_server(routes).await;

        let err = refused_apply(
            "signature-false",
            &server,
            vec![signer.public_key.clone()],
            "v1.0.0",
            "v1.2.3",
        )
        .await;
        assert!(err.contains("release signature"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded when the signature is false"
        );
    }

    #[tokio::test]
    async fn test_apply_refuses_signature_from_another_key_without_downloading_binary() {
        let trusted = TestSigner::new();
        let other = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &other, "v1.2.3").await;

        let err = refused_apply(
            "signature-other-key",
            &server,
            vec![trusted.public_key.clone()],
            "v1.0.0",
            "v1.2.3",
        )
        .await;
        assert!(err.contains("release signature"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded when signed by another key"
        );
    }

    #[tokio::test]
    async fn test_apply_refuses_modified_checksums_without_downloading_binary() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let mut routes = release_routes(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3");
        let modified = format!("{}  {ASSET_NAME}\n", sha256_hex(b"OTHER"));
        routes.insert("/checksums.txt".to_string(), http_ok(modified.as_bytes()));
        let server = spawn_tls_server(routes).await;

        let err = refused_apply(
            "signature-checksums-modified",
            &server,
            vec![signer.public_key.clone()],
            "v1.0.0",
            "v1.2.3",
        )
        .await;
        assert!(err.contains("release signature"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded when the checksums were modified"
        );
    }

    #[tokio::test]
    async fn test_apply_refuses_modified_trusted_comment_without_downloading_binary() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let checksums = format!("{}  {ASSET_NAME}\n", sha256_hex(&new_bin));
        let mut routes = release_routes(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3");
        // A real signature of another release, relabelled as the requested one.
        let modified = signer.sign(checksums.as_bytes(), "v0.9.0").replace(
            "trusted comment: huginn-worker version=v0.9.0",
            "trusted comment: huginn-worker version=v1.2.3",
        );
        assert!(modified.contains("version=v1.2.3"));
        routes.insert(
            "/checksums.txt.minisig".to_string(),
            http_ok(modified.as_bytes()),
        );
        let server = spawn_tls_server(routes).await;

        let err = refused_apply(
            "signature-comment-modified",
            &server,
            vec![signer.public_key.clone()],
            "v1.0.0",
            "v1.2.3",
        )
        .await;
        assert!(err.contains("release signature"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded when the trusted comment was modified"
        );
    }

    #[tokio::test]
    async fn test_apply_refuses_trusted_comment_for_another_version() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v9.9.9").await;

        let err = refused_apply(
            "signature-comment-version",
            &server,
            vec![signer.public_key.clone()],
            "v1.0.0",
            "v1.2.3",
        )
        .await;
        assert!(err.contains("v9.9.9"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded when the signed version differs"
        );
    }

    #[tokio::test]
    async fn test_apply_refuses_a_downgrade() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.9.9").await;

        let err = refused_apply(
            "update-downgrade",
            &server,
            vec![signer.public_key.clone()],
            "v2.0.0",
            "v1.9.9",
        )
        .await;
        assert!(err.contains("downgrade"), "err: {err}");
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded on downgrade refusal"
        );
    }

    #[tokio::test]
    async fn test_apply_accepts_equal_and_higher_versions() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3").await;

        for (label, current) in [("equal", "v1.2.3"), ("higher", "v1.2.2")] {
            let dir = temp_dir(&format!("update-{label}"));
            let path = write_current_binary(&dir).await;
            let updater = test_updater(vec![signer.public_key.clone()], current, None);
            updater
                .apply(spec_for(&server, &path, "v1.2.3"))
                .await
                .unwrap_or_else(|e| panic!("{label} version must be accepted: {e}"));
            let got = tokio::fs::read(&path).await.expect("read swapped binary");
            assert_eq!(got, new_bin, "{label}: binary content should be swapped");
            let _ = tokio::fs::remove_dir_all(&dir).await;
        }
    }

    #[tokio::test]
    async fn test_apply_refuses_unreadable_current_or_requested_version() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.2.3").await;

        let err = refused_apply(
            "version-current-invalid",
            &server,
            vec![signer.public_key.clone()],
            "dev",
            "v1.2.3",
        )
        .await;
        assert!(err.contains("current worker version"), "err: {err}");

        let err = refused_apply(
            "version-requested-invalid",
            &server,
            vec![signer.public_key.clone()],
            "v1.0.0",
            "not-a-version",
        )
        .await;
        assert!(err.contains("requested version"), "err: {err}");
    }

    #[tokio::test]
    async fn test_local_downgrade_exception_must_match_and_is_cleared_after_success() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.9.0").await;

        let dir = temp_dir("update-downgrade-exception");
        let path = write_current_binary(&dir).await;
        let state_path = dir.join("worker.json");
        save_state_with_downgrade(&state_path, Some("v1.9.1"));
        let updater = test_updater(
            vec![signer.public_key.clone()],
            "v2.0.0",
            Some(state_path.clone()),
        );

        let err = updater
            .apply(spec_for(&server, &path, "v1.9.0"))
            .await
            .expect_err("a non-matching downgrade exception must not allow the update");
        assert!(err.to_string().contains("downgrade"), "err: {err}");
        assert_eq!(
            crate::config::load(&state_path)
                .expect("load state")
                .allow_downgrade_to,
            Some("v1.9.1".to_string()),
            "the non-matching exception must stay untouched"
        );
        assert_eq!(
            tokio::fs::read(&path).await.expect("read binary"),
            b"OLD-BINARY"
        );

        save_state_with_downgrade(&state_path, Some("v1.9.0"));
        updater
            .apply(spec_for(&server, &path, "v1.9.0"))
            .await
            .expect("the exact local downgrade exception must allow the update");
        assert_eq!(tokio::fs::read(&path).await.expect("read binary"), new_bin);
        assert_eq!(
            crate::config::load(&state_path)
                .expect("load state")
                .allow_downgrade_to,
            None,
            "the downgrade exception must be cleared after a successful update"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_apply_succeeds_when_clearing_downgrade_exception_fails() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let server = release_server(&new_bin, &sha256_hex(&new_bin), &signer, "v1.9.0").await;

        let dir = temp_dir("update-downgrade-clear-fails");
        let path = write_current_binary(&dir).await;
        let state_path = dir.join("worker.json");
        save_state_with_downgrade(&state_path, Some("v1.9.0"));
        std::fs::create_dir(dir.join("worker.json.lock")).expect("create lock directory");
        let updater = test_updater(
            vec![signer.public_key.clone()],
            "v2.0.0",
            Some(state_path.clone()),
        );

        updater
            .apply(spec_for(&server, &path, "v1.9.0"))
            .await
            .expect("a failed downgrade-exception cleanup must not fail the update");
        assert_eq!(
            tokio::fs::read(&path).await.expect("read binary"),
            new_bin,
            "binary content should be swapped"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_local_downgrade_exception_still_requires_valid_signature() {
        let signer = TestSigner::new();
        let new_bin = elf_bytes(b"NEW-BINARY-CONTENT");
        let mut routes = release_routes(&new_bin, &sha256_hex(&new_bin), &signer, "v1.9.0");
        routes.remove("/checksums.txt.minisig");
        let server = spawn_tls_server(routes).await;

        let dir = temp_dir("update-downgrade-unsigned");
        let path = write_current_binary(&dir).await;
        let state_path = dir.join("worker.json");
        save_state_with_downgrade(&state_path, Some("v1.9.0"));
        let updater = test_updater(
            vec![signer.public_key.clone()],
            "v2.0.0",
            Some(state_path.clone()),
        );

        let err = updater
            .apply(spec_for(&server, &path, "v1.9.0"))
            .await
            .expect_err("an older binary must still be signed");
        assert!(err.to_string().contains("release signature"), "err: {err}");
        assert_eq!(
            tokio::fs::read(&path).await.expect("read binary"),
            b"OLD-BINARY"
        );
        assert_eq!(
            crate::config::load(&state_path)
                .expect("load state")
                .allow_downgrade_to,
            Some("v1.9.0".to_string()),
            "a failed update must not clear the exception"
        );
        assert!(
            !server.requested_paths().iter().any(|p| p == "/bin"),
            "binary must not be downloaded when the signature is missing"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn test_embedded_release_keys_are_empty_or_valid() {
        for (name, contents) in [
            ("release-keys/current.pub", CURRENT_RELEASE_KEY),
            ("release-keys/next.pub", NEXT_RELEASE_KEY),
        ] {
            let _ = parse_release_key_file(contents, name)
                .unwrap_or_else(|e| panic!("invalid embedded release key in {name}: {e}"));
        }
        assert!(parse_release_key_file("# only a comment\n", "comment")
            .expect("comment-only key file is empty")
            .is_none());
        assert!(
            parse_release_key_file("not-a-key\n", "invalid").is_err(),
            "a non-empty invalid key file must be rejected"
        );
    }

    #[test]
    fn test_minisig_url_appends_to_path_and_preserves_query() {
        let allowed = vec!["github.com".to_string()];
        assert_eq!(
            minisig_url(
                "https://github.com/releases/checksums.txt?token=abc&x=1",
                &allowed
            )
            .expect("minisig url"),
            "https://github.com/releases/checksums.txt.minisig?token=abc&x=1"
        );
        assert_eq!(
            minisig_url("https://github.com/checksums.txt", &allowed).expect("minisig url"),
            "https://github.com/checksums.txt.minisig"
        );
        assert!(matches!(
            minisig_url("https://evil.example.com/checksums.txt", &allowed),
            Err(Error::HostNotAllowed(_))
        ));
    }

    #[test]
    fn test_parse_worker_version_strips_one_v_and_ignores_build_metadata() {
        assert_eq!(
            parse_worker_version("v1.2.3").expect("version").to_string(),
            "1.2.3"
        );
        assert!(parse_worker_version("vv1.2.3").is_err());
        let first = parse_worker_version("v1.2.3+build.1").expect("version");
        let second = parse_worker_version("1.2.3+build.2").expect("version");
        assert_eq!(first.cmp_precedence(&second), Ordering::Equal);
    }

    #[test]
    fn test_base_name_matches_go_filepath_base() {
        assert_eq!(
            base_name("huginn-worker-linux-amd64"),
            "huginn-worker-linux-amd64"
        );
        assert_eq!(
            base_name("releases/v1.2/huginn-worker-linux-amd64"),
            "huginn-worker-linux-amd64"
        );
        assert_eq!(base_name(""), ".");
        assert_eq!(base_name("/"), "/");
        assert_eq!(base_name("abc/"), "abc");
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }
}
