//! Task/queue event services (port of `hub/app/core/task_events.py`).
//!
//! [`task_events`] is the in-process notifier that connects task creation,
//! result submission and the worker long-poll: waiters park on per-VM queue
//! wakes and per-task completion wakes instead of polling the database.
// Facade re-exports of the event bus (shared contract of routes/*).
#![allow(unused_imports)]
// The wake API is consumed by the routes/services layers landing later in the
// migration (sweepers, /tasks/{id}/wait); suppress dead-code noise in this
// self-contained module so `cargo clippy -- -D warnings` stays clean meanwhile.
#![allow(dead_code)]

pub mod task_events;

pub use task_events::{PendingQueueWakes, QueuePollGuard, QueueWaiter, TaskEvents, TaskWaiter};
pub mod audit_anchor;
pub mod backup;
pub mod browser_engine;
pub mod ldap;
pub mod mcp_tokens;
pub mod metrics;
pub mod notifications;
pub mod oidc;
pub mod rate_limit;
pub mod retention;
pub mod shutdown;
pub mod stream_limits;
pub mod versioning;
pub mod webauthn;

/// True for loopback targets: `localhost` (case-insensitive) or any loopback
/// IP literal (IPv4 `127.0.0.0/8`, IPv6 `::1`), brackets stripped. The host is
/// PARSED as an IP — a DNS name that merely looks like one (`127.evil.com`)
/// does not parse and is not loopback (L-1). Shared by the webhook URL policy
/// (services/notifications) and the S3 endpoint validation
/// (services/backup).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Test-only key material shared by the service modules' fixtures.
#[cfg(test)]
pub(crate) mod test_keys {
    /// A distinct, ephemeral P-256 secret key per call. The scalar comes from
    /// a process-local counter (never zero, always below the group order), so
    /// the fixtures are reproducible and two of them never share a key. The
    /// elliptic-curve stack (0.14) no longer ships an OS RNG inside
    /// `rand_core`, so the keys are derived rather than sampled.
    pub(crate) fn ephemeral_p256_key() -> p256::SecretKey {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let mut bytes = [0u8; 32];
        bytes[28..].copy_from_slice(&n.to_be_bytes());
        p256::SecretKey::from_slice(&bytes).expect("counter-derived scalar is in range")
    }
}
