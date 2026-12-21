//! Huginn MCP server configuration (env prefix `HUGINN_MCP_`).
//! Mirrors mcp/app/config.py.

use std::net::IpAddr;
use std::time::Duration;

/// Minimum accepted length of `HUGINN_MCP_SERVICE_TOKEN`. The token is the
/// MCP's only credential towards the hub (it is sent in `X-MCP-Service-Token`
/// on every call), so a short or unset value must never reach the hub: an
/// empty token would be accepted by a hub configured with an empty token
/// (`constant_time_equals("", "")`), which turns the MCP into an
/// unauthenticated fleet-control proxy.
pub const MIN_SERVICE_TOKEN_LEN: usize = 32;

/// Placeholders that must never be used as a real service token.
const PLACEHOLDER_MARKERS: [&str; 6] = [
    "change-me",
    "change_me",
    "changeme",
    "placeholder",
    "example",
    "your-token",
];

const ACCEPTED_TRANSPORTS: [&str; 2] = ["stdio", "streamable-http"];

fn invalid_transport_message(transport: &str) -> String {
    format!(
        "invalid HUGINN_MCP_TRANSPORT value {transport:?}: accepted values are {}",
        ACCEPTED_TRANSPORTS.join(", ")
    )
}

pub struct Settings {
    pub hub_url: String,
    pub service_token: String,
    /// Per-user MCP token forwarded as `X-MCP-On-Behalf-Of` in stdio mode.
    /// Ignored (and never validated) in streamable-http mode, where each
    /// client presents its own Bearer token.
    pub user_token: String,
    /// "stdio" (default) or "streamable-http".
    pub transport: String,
    pub host: String,
    pub port: u16,
    /// Trust X-Real-IP / X-Forwarded-For from the peer (fail-closed: only the
    /// direct peer is used otherwise). Set to "true"/"1" ONLY when an edge
    /// proxy stamps these headers (the bundled Caddyfile does, with
    /// header_up X-Real-IP). A directly exposed port would otherwise let any
    /// client spoof its IP and bypass the MCP tokens' IP allow-lists.
    pub trust_proxy: bool,
    /// Networks (CIDR or bare IP) of the reverse proxies allowed to stamp the
    /// client-IP headers. When empty, the headers are trusted from ANY peer
    /// (legacy behaviour) — that is only safe when the MCP port is reachable
    /// exclusively through the proxy. Set this to the proxy's network (e.g.
    /// `172.16.0.0/12`) to make the header trust verifiable.
    pub trusted_proxy_cidrs: Vec<String>,
    /// First environment parsing error found at load time (reported by `validate`).
    pub config_error: Option<String>,
}

impl Settings {
    pub fn from_env() -> Self {
        let mut config_error = None;
        let transport = match std::env::var("HUGINN_MCP_TRANSPORT") {
            Err(_) => "stdio".into(),
            Ok(raw) => match raw.trim() {
                "" => "stdio".into(),
                trimmed => trimmed.to_string(),
            },
        };
        if !ACCEPTED_TRANSPORTS.contains(&transport.as_str()) {
            config_error = Some(invalid_transport_message(&transport));
        }
        let port = match std::env::var("HUGINN_MCP_PORT") {
            Err(_) => 9000,
            Ok(raw) if raw.trim().is_empty() => 9000,
            Ok(raw) => match raw.trim().parse::<u16>() {
                Ok(p) if p != 0 => p,
                _ => {
                    if config_error.is_none() {
                        config_error = Some(format!(
                            "invalid HUGINN_MCP_PORT value {raw:?}: accepted values are an integer between 1 and 65535"
                        ));
                    }
                    9000
                }
            },
        };
        let trust_proxy = match std::env::var("HUGINN_MCP_TRUST_PROXY") {
            Err(_) => false,
            Ok(raw) if raw.trim().is_empty() => false,
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => true,
                "false" | "0" | "no" | "off" => false,
                _ => {
                    if config_error.is_none() {
                        config_error = Some(format!(
                            "invalid HUGINN_MCP_TRUST_PROXY value {raw:?}: accepted values are true, 1, yes, on, false, 0, no, off"
                        ));
                    }
                    false
                }
            },
        };
        Self {
            hub_url: std::env::var("HUGINN_MCP_HUB_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "http://hub:8000".into()),
            service_token: std::env::var("HUGINN_MCP_SERVICE_TOKEN")
                .unwrap_or_default()
                .trim()
                .to_string(),
            user_token: std::env::var("HUGINN_MCP_USER_TOKEN")
                .unwrap_or_default()
                .trim()
                .to_string(),
            transport,
            host: std::env::var("HUGINN_MCP_HOST")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "127.0.0.1".into()),
            port,
            trust_proxy,
            trusted_proxy_cidrs: std::env::var("HUGINN_MCP_TRUSTED_PROXY_CIDRS")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            config_error,
        }
    }

    /// Startup gate: refuse to run with a missing/short service token.
    ///
    /// The MCP is a *credentialed* façade: the hub authenticates it with the
    /// service token on every call, and a service token alone is refused — each
    /// call also needs a per-user MCP token, whose role is capped at `operator`.
    /// An unset service token would be sent as an empty header, so failing
    /// loudly at startup is the only safe behaviour.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(err) = &self.config_error {
            return Err(err.clone());
        }
        if !ACCEPTED_TRANSPORTS.contains(&self.transport.as_str()) {
            return Err(invalid_transport_message(&self.transport));
        }
        let token = self.service_token.as_str();
        if token.is_empty() {
            return Err(
                "HUGINN_MCP_SERVICE_TOKEN is not set — the MCP authenticates to the hub with it \
                 (generate one with `openssl rand -hex 32`)"
                    .to_string(),
            );
        }
        if token.len() < MIN_SERVICE_TOKEN_LEN {
            return Err(format!(
                "HUGINN_MCP_SERVICE_TOKEN is too short ({} bytes, minimum {MIN_SERVICE_TOKEN_LEN}) \
                 — generate one with `openssl rand -hex 32`",
                token.len()
            ));
        }
        if self.transport != "streamable-http" && self.user_token.trim().is_empty() {
            return Err(
                "HUGINN_MCP_USER_TOKEN is required in stdio mode — create a per-user MCP token \
                 in the dashboard (MCP Tokens) so hub calls are attributed to a user"
                    .to_string(),
            );
        }
        for entry in &self.trusted_proxy_cidrs {
            if parse_network(entry).is_none() {
                return Err(format!(
                    "HUGINN_MCP_TRUSTED_PROXY_CIDRS contains an invalid network: {entry}"
                ));
            }
        }
        Ok(())
    }

    /// Non-fatal warnings about a technically valid but suspicious token.
    pub fn warnings(&self) -> Vec<String> {
        let token = self.service_token.to_ascii_lowercase();
        if PLACEHOLDER_MARKERS.iter().any(|m| token.contains(m)) {
            return vec![
                "HUGINN_MCP_SERVICE_TOKEN looks like a placeholder — replace it with a generated \
                 secret (`openssl rand -hex 32`)"
                    .to_string(),
            ];
        }
        Vec::new()
    }

    /// The trusted-proxy networks, parsed. Invalid entries are rejected at
    /// startup by `validate()`; any remaining unparseable entry is skipped as
    /// a defensive fallback.
    pub fn trusted_proxy_networks(&self) -> Vec<(IpAddr, u32)> {
        self.trusted_proxy_cidrs
            .iter()
            .filter_map(|s| parse_network(s))
            .collect()
    }
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("hub_url", &self.hub_url)
            .field("service_token", &"<redacted>")
            .field("user_token", &"<redacted>")
            .field("transport", &self.transport)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("trust_proxy", &self.trust_proxy)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .finish()
    }
}

/// Parse `"1.2.3.4"`, `"1.2.3.4/24"` or `"2001:db8::/32"` into an address and
/// a prefix length. A bare address behaves as a host route (/32, /128).
pub fn parse_network(value: &str) -> Option<(IpAddr, u32)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (addr, prefix) = match value.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix.parse::<u32>().ok()?)),
        None => (value, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        None => Some((ip, max)),
        Some(p) if p <= max => Some((ip, p)),
        Some(_) => None,
    }
}

pub const HUB_TIMEOUT: Duration = Duration::from_secs(30);
pub const WHOAMI_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(token: &str) -> Settings {
        Settings {
            hub_url: "http://hub:8000".into(),
            service_token: token.into(),
            user_token: String::new(),
            transport: "streamable-http".into(),
            host: "127.0.0.1".into(),
            port: 9000,
            trust_proxy: true,
            trusted_proxy_cidrs: vec![],
            config_error: None,
        }
    }

    #[test]
    fn validate_requires_a_user_token_for_stdio_but_ignores_it_for_http() {
        let mut stdio = settings(&"a".repeat(32));
        stdio.transport = "stdio".into();
        let err = stdio.validate().unwrap_err();
        assert!(err.contains("HUGINN_MCP_USER_TOKEN"), "{err}");
        stdio.user_token = "   ".into();
        assert!(stdio.validate().is_err());
        stdio.user_token = "test-user-token".into();
        assert!(stdio.validate().is_ok());

        let mut http = settings(&"a".repeat(32));
        http.transport = "streamable-http".into();
        http.user_token = String::new();
        assert!(http.validate().is_ok());
        http.user_token = "ignored-by-http".into();
        assert!(http.validate().is_ok());
    }

    #[test]
    fn debug_redacts_both_tokens() {
        let mut s = settings(&"a".repeat(32));
        s.user_token = "test-user-token".into();
        let rendered = format!("{s:?}");
        assert!(!rendered.contains(&"a".repeat(32)));
        assert!(!rendered.contains("test-user-token"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn validate_rejects_missing_or_short_service_token() {
        assert!(settings("").validate().is_err());
        assert!(settings("   ").validate().is_err());
        assert!(settings("short").validate().is_err());
        assert!(settings(&"a".repeat(31)).validate().is_err());
        assert!(settings(&"a".repeat(32)).validate().is_ok());
    }

    #[test]
    fn validate_accepts_a_generated_token() {
        let token = "cdd677ccacfef7be3bd00cc10e92ce54f53a02d3cb8c25e53e5ff861e8d29172";
        assert!(settings(token).validate().is_ok());
        assert!(settings(token).warnings().is_empty());
    }

    #[test]
    fn warnings_flag_placeholder_tokens() {
        assert!(settings(&"a".repeat(32)).warnings().is_empty());
        let placeholder = "change-me-openssl-rand-hex-32-xxxx";
        assert!(settings(placeholder).validate().is_ok());
        assert!(!settings(placeholder).warnings().is_empty());
    }

    #[test]
    fn networks_are_parsed() {
        assert_eq!(
            parse_network("10.0.0.0/8"),
            Some(("10.0.0.0".parse().unwrap(), 8))
        );
        assert_eq!(
            parse_network("10.0.0.1"),
            Some(("10.0.0.1".parse().unwrap(), 32))
        );
        assert_eq!(
            parse_network("2001:db8::/32"),
            Some(("2001:db8::".parse().unwrap(), 32))
        );
        assert_eq!(parse_network("10.0.0.0/33"), None);
        assert_eq!(parse_network("garbage"), None);
        assert_eq!(parse_network(""), None);
    }

    fn settings_with_cidrs(cidrs: &[&str]) -> Settings {
        let mut s = settings(&"a".repeat(32));
        s.trusted_proxy_cidrs = cidrs.iter().map(|c| (*c).to_string()).collect();
        s
    }

    #[test]
    fn validate_rejects_invalid_trusted_proxy_cidrs() {
        for bad in ["10.0.0.0/33", "foo", "10.0.0.0/", "2001:db8::/129"] {
            let err = settings_with_cidrs(&[bad]).validate().unwrap_err();
            assert!(err.contains("HUGINN_MCP_TRUSTED_PROXY_CIDRS"), "{err}");
            assert!(err.contains(bad), "{err}");
        }
        let err = settings_with_cidrs(&["10.88.0.0/16", "foo"])
            .validate()
            .unwrap_err();
        assert!(err.contains("HUGINN_MCP_TRUSTED_PROXY_CIDRS"), "{err}");
        assert!(err.contains("foo"), "{err}");
    }

    #[test]
    fn validate_accepts_empty_or_valid_trusted_proxy_cidrs() {
        assert!(settings_with_cidrs(&[]).validate().is_ok());
        assert!(settings_with_cidrs(&["10.88.0.0/16"]).validate().is_ok());
        assert!(settings_with_cidrs(&["127.0.0.1"]).validate().is_ok());
        assert!(settings_with_cidrs(&["2001:db8::/32"]).validate().is_ok());
        assert!(settings_with_cidrs(&["10.88.0.0/16", "127.0.0.1"])
            .validate()
            .is_ok());
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn clear_mcp_env() {
        for key in [
            "HUGINN_MCP_HUB_URL",
            "HUGINN_MCP_SERVICE_TOKEN",
            "HUGINN_MCP_USER_TOKEN",
            "HUGINN_MCP_TRANSPORT",
            "HUGINN_MCP_HOST",
            "HUGINN_MCP_PORT",
            "HUGINN_MCP_TRUST_PROXY",
            "HUGINN_MCP_TRUSTED_PROXY_CIDRS",
        ] {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn from_env_rejects_invalid_values_with_accepted_choices() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_mcp_env();
        std::env::set_var("HUGINN_MCP_SERVICE_TOKEN", "a".repeat(32));
        std::env::set_var("HUGINN_MCP_USER_TOKEN", "user-token");

        std::env::set_var("HUGINN_MCP_TRANSPORT", "http");
        let err = Settings::from_env().validate().unwrap_err();
        assert!(err.contains("HUGINN_MCP_TRANSPORT"), "{err}");
        assert!(err.contains("stdio"), "{err}");
        assert!(err.contains("streamable-http"), "{err}");

        std::env::set_var("HUGINN_MCP_TRANSPORT", "streamable-http");
        std::env::set_var("HUGINN_MCP_PORT", "not-a-port");
        let err = Settings::from_env().validate().unwrap_err();
        assert!(err.contains("HUGINN_MCP_PORT"), "{err}");
        assert!(err.contains("65535"), "{err}");

        std::env::set_var("HUGINN_MCP_PORT", "9000");
        std::env::set_var("HUGINN_MCP_TRUST_PROXY", "maybe");
        let err = Settings::from_env().validate().unwrap_err();
        assert!(err.contains("HUGINN_MCP_TRUST_PROXY"), "{err}");
        assert!(err.contains("true"), "{err}");
        assert!(err.contains("false"), "{err}");

        clear_mcp_env();
    }

    #[test]
    fn from_env_treats_empty_values_as_defaults_and_trims_transport() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_mcp_env();
        std::env::set_var("HUGINN_MCP_SERVICE_TOKEN", "a".repeat(32));
        std::env::set_var("HUGINN_MCP_USER_TOKEN", "user-token");
        std::env::set_var("HUGINN_MCP_TRANSPORT", "   ");
        std::env::set_var("HUGINN_MCP_PORT", "");
        std::env::set_var("HUGINN_MCP_TRUST_PROXY", "  ");

        let s = Settings::from_env();
        assert_eq!(s.transport, "stdio");
        assert_eq!(s.port, 9000);
        assert!(!s.trust_proxy);
        assert!(s.validate().is_ok(), "{:?}", s.validate());

        std::env::set_var("HUGINN_MCP_TRANSPORT", " streamable-http\n");
        let s = Settings::from_env();
        assert_eq!(s.transport, "streamable-http");
        assert!(s.validate().is_ok(), "{:?}", s.validate());
        clear_mcp_env();
    }

    #[test]
    fn from_env_treats_empty_hub_url_as_default() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_mcp_env();
        std::env::set_var("HUGINN_MCP_SERVICE_TOKEN", "a".repeat(32));
        std::env::set_var("HUGINN_MCP_USER_TOKEN", "user-token");

        std::env::set_var("HUGINN_MCP_HUB_URL", "");
        assert_eq!(Settings::from_env().hub_url, "http://hub:8000");

        std::env::set_var("HUGINN_MCP_HUB_URL", "   ");
        assert_eq!(Settings::from_env().hub_url, "http://hub:8000");

        std::env::set_var("HUGINN_MCP_HOST", "  ");
        assert_eq!(Settings::from_env().host, "127.0.0.1");

        clear_mcp_env();
    }

    #[test]
    fn from_env_trims_tokens_once_at_load() {
        let _guard = ENV_LOCK.lock().unwrap();
        clear_mcp_env();
        std::env::set_var("HUGINN_MCP_SERVICE_TOKEN", format!("{}\n", "b".repeat(32)));
        std::env::set_var("HUGINN_MCP_USER_TOKEN", "user-token\r\n");
        let s = Settings::from_env();
        assert_eq!(s.service_token, "b".repeat(32));
        assert_eq!(s.user_token, "user-token");
        clear_mcp_env();
    }
}
