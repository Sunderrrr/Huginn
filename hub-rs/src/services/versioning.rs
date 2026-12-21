//! Release URL construction with the worker-side SSRF allowlist
//! (moved out of `routes/worker.rs` — the service layer owns versioning).

use crate::models::enums::WorkerArch;

/// Operating systems supported by the published worker artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerOs {
    Linux,
    Windows,
}

impl WorkerOs {
    /// Read the reported OS, treating older enrollments without OS metadata as Linux.
    pub fn from_vm(vm: &crate::models::vm::VM) -> Self {
        match vm.os_info.get("os").and_then(serde_json::Value::as_str) {
            Some("windows") => Self::Windows,
            _ => Self::Linux,
        }
    }

    fn asset_name(self, arch: WorkerArch) -> String {
        match self {
            Self::Linux => format!("huginn-worker-linux-{}", arch.as_str()),
            Self::Windows => format!("huginn-worker-windows-{}.exe", arch.as_str()),
        }
    }
}

/// SSRF-validated release URL object for update tasks — port of
/// `versioning.build_release_urls` (GitHub `owner/repo` mode or self-hosted
/// base-URL mode). This is the `urls` value `models::task::UpdateTaskNew`
/// expects; it should move to a shared `services::versioning` module when that
/// lands (INTEGRATION_NOTES.md).
pub fn build_release_urls(
    repo: &str,
    version: &str,
    arch: WorkerArch,
    os: WorkerOs,
    allowed_domains: &[String],
) -> Result<serde_json::Value, String> {
    let asset = os.asset_name(arch);
    if !valid_version(version) {
        return Err(format!("invalid version: {version:?}"));
    }
    let urls = if let Some(base) = repo
        .strip_prefix("https://")
        .or(repo.strip_prefix("http://"))
    {
        // Self-hosted mode: repo is a base URL.
        let scheme = if repo.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        let base = format!("{scheme}://{base}");
        let base = base.trim_end_matches('/');
        serde_json::json!({
            "binary_url": format!("{base}/{asset}"),
            "checksums_url": format!("{base}/checksums.txt"),
            "asset_name": asset,
            "version": version,
        })
    } else {
        // GitHub releases mode: repo is owner/repo.
        if !valid_repo(repo) {
            return Err(format!("invalid repo: {repo:?}"));
        }
        let base = format!("https://github.com/{repo}/releases/download/{version}");
        serde_json::json!({
            "binary_url": format!("{base}/{asset}"),
            "checksums_url": format!("{base}/checksums.txt"),
            "asset_name": asset,
            "version": version,
        })
    };
    validate_url_host(urls["binary_url"].as_str().unwrap(), allowed_domains)?;
    validate_url_host(urls["checksums_url"].as_str().unwrap(), allowed_domains)?;
    Ok(urls)
}

/// True when `target` is an older release than `current` by semver precedence
/// (an optional leading `v` is accepted). Unparseable versions return `false`
/// so callers keep their existing behavior.
pub fn is_downgrade(target: &str, current: &str) -> bool {
    fn parse(raw: &str) -> Option<semver::Version> {
        semver::Version::parse(raw.strip_prefix('v').unwrap_or(raw)).ok()
    }
    match (parse(target), parse(current)) {
        (Some(target), Some(current)) => {
            target.cmp_precedence(&current) == std::cmp::Ordering::Less
        }
        _ => false,
    }
}

/// A tag like "v1.2.3" — same character class as `versioning._VERSION_RE`.
pub fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-'))
}
/// "owner/repo" — no path traversal, no userinfo, no metacharacters.
pub fn valid_repo(repo: &str) -> bool {
    let parts: Vec<&str> = repo.split('/').collect();
    parts.len() == 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        })
}
/// Canonical host name for an allow-list domain: trimmed, lower-case, without
/// a trailing dot, and with numeric IPv4 forms (octal, hex, integer) parsed to
/// the regular dotted-quad form. Returns `None` for anything that is not a
/// bare hostname or IP literal.
pub(crate) fn canonical_domain(domain: &str) -> Option<String> {
    let trimmed = domain.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed
            .chars()
            .any(|c| matches!(c, '/' | ':' | '?' | '#' | '@' | '\\'))
    {
        return None;
    }
    let stripped = trimmed.trim_end_matches('.');
    if stripped.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(&format!("http://{stripped}/")).ok()?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return None;
    }
    let host = parsed
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(host)
}

/// Every release URL host must be on the allowlist (defense in depth; the
/// worker enforces the same list on its side). Both sides are compared in
/// canonical form so case, a trailing dot and numeric IPv4 spellings cannot
/// bypass the check.
pub fn validate_url_host(url: &str, allowed_domains: &[String]) -> Result<(), String> {
    let Some((scheme, _)) = url.split_once("://") else {
        return Err(format!("release URL must be http or https: {url:?}"));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(format!("release URL must be http or https: {url:?}"));
    }
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return Err(format!("release URL must be http or https: {url:?}"));
    };
    let host = parsed
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !allowed_domains
        .iter()
        .filter_map(|d| canonical_domain(d))
        .any(|d| d == host)
    {
        return Err(format!("release host {host:?} not in allowlist"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_allowlist_uses_canonical_hosts() {
        let domains = vec!["GITHUB.COM.".to_string()];
        assert!(validate_url_host("https://github.com./x", &domains).is_ok());
        assert!(validate_url_host("https://GITHUB.COM/x", &domains).is_ok());
        assert!(validate_url_host("https://evil.example/x", &domains).is_err());
        let loopback = vec!["127.0.0.1".to_string()];
        assert!(validate_url_host("https://0177.0.0.1/x", &loopback).is_ok());
        assert!(validate_url_host("https://0x7f000001/x", &loopback).is_ok());
        assert!(validate_url_host("https://2130706433/x", &loopback).is_ok());
        assert!(validate_url_host("not a url", &domains).is_err());
        assert!(validate_url_host("https://", &domains).is_err());
    }

    #[test]
    fn is_downgrade_uses_semver_precedence_with_optional_v() {
        assert!(is_downgrade("v1.2.3", "v1.10.0"));
        assert!(is_downgrade("1.2.3", "v1.2.4"));
        assert!(is_downgrade("v1.0.0-rc.1", "v1.0.0"));
        assert!(!is_downgrade("v1.2.3", "v1.2.3"));
        assert!(!is_downgrade("v1.2.3", "1.2.3"));
        assert!(!is_downgrade("v2.0.0", "v1.9.9"));
        assert!(!is_downgrade("1.0.0+a", "1.0.0+b"));
        assert!(!is_downgrade("nightly", "v1.0.0"));
        assert!(!is_downgrade("v1.0.0", "nightly"));
    }
}
