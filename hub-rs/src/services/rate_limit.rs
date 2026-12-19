//! Token-bucket rate limiting for the execution endpoints.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_TRACKED_BUCKETS: usize = 100_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "varchar", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum RateProfile {
    Human,
    #[default]
    Agent,
    Batch,
}

impl RateProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Batch => "batch",
        }
    }

    pub fn limits(self, kind: CounterKind) -> (u32, u32) {
        match (self, kind) {
            (Self::Human, CounterKind::Action) => (30, 10),
            (Self::Human, CounterKind::Browser) => (10, 3),
            (Self::Human, CounterKind::Command) => (10, 3),
            (Self::Agent, CounterKind::Action) => (120, 30),
            (Self::Agent, CounterKind::Browser) => (30, 10),
            (Self::Agent, CounterKind::Command) => (20, 5),
            (Self::Batch, CounterKind::Action) => (300, 100),
            (Self::Batch, CounterKind::Browser) => (10, 3),
            (Self::Batch, CounterKind::Command) => (10, 3),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterKind {
    Action,
    Browser,
    Command,
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

#[derive(Debug)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[derive(Debug, Clone)]
pub struct ManualClock {
    now: Arc<Mutex<Instant>>,
}

impl ManualClock {
    pub fn new(start: Instant) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
        }
    }

    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        *now += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
    rate_per_minute: f64,
    capacity: f64,
}

impl Bucket {
    fn full(capacity: f64, now: Instant, rate_per_minute: f64) -> Self {
        Self {
            tokens: capacity,
            last: now,
            rate_per_minute,
            capacity,
        }
    }

    fn refilled(&self, now: Instant, rate_per_minute: f64, capacity: f64) -> Self {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        let tokens = (self.tokens + elapsed * rate_per_minute / 60.0).min(capacity);
        Self {
            tokens,
            last: now,
            rate_per_minute,
            capacity,
        }
    }
}

#[derive(Debug)]
struct Inner {
    action: HashMap<String, Bucket>,
    browser: HashMap<String, Bucket>,
    command: HashMap<String, Bucket>,
    vms: HashMap<String, Bucket>,
    global: Bucket,
}

impl Inner {
    fn tracked_buckets(&self) -> usize {
        self.action.len() + self.browser.len() + self.command.len() + self.vms.len()
    }

    fn purge_full(&mut self, now: Instant) {
        fn purge(map: &mut HashMap<String, Bucket>, now: Instant) {
            map.retain(|_, bucket| {
                let refilled = bucket.refilled(now, bucket.rate_per_minute, bucket.capacity);
                refilled.tokens < refilled.capacity
            });
        }
        purge(&mut self.action, now);
        purge(&mut self.browser, now);
        purge(&mut self.command, now);
        purge(&mut self.vms, now);
    }
}

#[derive(Debug, Clone, Copy)]
enum Scope {
    Action,
    Browser,
    Command,
    Vm,
    Global,
}

struct Demand {
    scope: Scope,
    key: String,
    rate_per_minute: f64,
    capacity: f64,
    cost: f64,
}

struct Computed {
    scope: Scope,
    key: String,
    bucket: Bucket,
    cost: f64,
}

fn ceil_seconds(wait: f64) -> u64 {
    if !wait.is_finite() {
        return 60;
    }
    let rounded = (wait - 1e-9).ceil();
    if rounded < 1.0 {
        1
    } else {
        rounded as u64
    }
}

#[derive(Clone)]
pub struct ExecutionRateLimiter {
    inner: Arc<Mutex<Inner>>,
    clock: Arc<dyn Clock>,
    vm_per_minute: u32,
    global_per_minute: u32,
}

impl std::fmt::Debug for ExecutionRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutionRateLimiter")
            .field("vm_per_minute", &self.vm_per_minute)
            .field("global_per_minute", &self.global_per_minute)
            .finish_non_exhaustive()
    }
}

impl ExecutionRateLimiter {
    pub fn new(vm_per_minute: u32, global_per_minute: u32) -> Self {
        Self::with_clock(vm_per_minute, global_per_minute, Arc::new(SystemClock))
    }

    pub fn with_clock(vm_per_minute: u32, global_per_minute: u32, clock: Arc<dyn Clock>) -> Self {
        let now = clock.now();
        Self {
            inner: Arc::new(Mutex::new(Inner {
                action: HashMap::new(),
                browser: HashMap::new(),
                command: HashMap::new(),
                vms: HashMap::new(),
                global: Bucket::full(global_per_minute as f64, now, global_per_minute as f64),
            })),
            clock,
            vm_per_minute,
            global_per_minute,
        }
    }

    /// Atomically spend `profile_cost` tokens from the profile bucket and
    /// `global_cost` tokens from the global bucket, plus one token from each VM
    /// bucket. On refusal nothing is spent. The error carries the Retry-After
    /// delay in whole seconds.
    pub fn consume(
        &self,
        principal_key: &str,
        profile: RateProfile,
        kind: CounterKind,
        vm_ids: &[Uuid],
        profile_cost: u32,
        global_cost: u32,
    ) -> Result<(), u64> {
        if profile_cost == 0 && global_cost == 0 {
            return Ok(());
        }
        let now = self.clock.now();
        let (profile_rate, profile_burst) = profile.limits(kind);
        let profile_scope = match kind {
            CounterKind::Action => Scope::Action,
            CounterKind::Browser => Scope::Browser,
            CounterKind::Command => Scope::Command,
        };
        let vm_rate = self.vm_per_minute as f64;
        let global_rate = self.global_per_minute as f64;
        let mut demands = Vec::with_capacity(vm_ids.len() + 2);
        demands.push(Demand {
            scope: profile_scope,
            key: principal_key.to_owned(),
            rate_per_minute: profile_rate as f64,
            capacity: profile_burst as f64,
            cost: profile_cost as f64,
        });
        demands.push(Demand {
            scope: Scope::Global,
            key: "global".to_owned(),
            rate_per_minute: global_rate,
            capacity: global_rate,
            cost: global_cost as f64,
        });
        for vm_id in vm_ids {
            demands.push(Demand {
                scope: Scope::Vm,
                key: vm_id.to_string(),
                rate_per_minute: vm_rate,
                capacity: vm_rate,
                cost: 1.0,
            });
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.tracked_buckets() > MAX_TRACKED_BUCKETS {
            inner.purge_full(now);
        }

        let mut computed = Vec::with_capacity(demands.len());
        let mut retry_after = 0u64;
        let mut limited = false;
        for demand in &demands {
            let existing = match demand.scope {
                Scope::Action => inner.action.get(&demand.key),
                Scope::Browser => inner.browser.get(&demand.key),
                Scope::Command => inner.command.get(&demand.key),
                Scope::Vm => inner.vms.get(&demand.key),
                Scope::Global => Some(&inner.global),
            };
            let bucket = existing
                .map(|bucket| bucket.refilled(now, demand.rate_per_minute, demand.capacity))
                .unwrap_or_else(|| Bucket::full(demand.capacity, now, demand.rate_per_minute));
            if bucket.tokens + 1e-9 < demand.cost {
                limited = true;
                let rate_per_second = demand.rate_per_minute / 60.0;
                let wait = if rate_per_second > 0.0 {
                    (demand.cost - bucket.tokens) / rate_per_second
                } else {
                    f64::INFINITY
                };
                retry_after = retry_after.max(ceil_seconds(wait));
            }
            computed.push(Computed {
                scope: demand.scope,
                key: demand.key.clone(),
                bucket,
                cost: demand.cost,
            });
        }
        if limited {
            return Err(retry_after.max(1));
        }

        for item in computed {
            let mut bucket = item.bucket;
            bucket.tokens = (bucket.tokens - item.cost).max(0.0);
            match item.scope {
                Scope::Action => {
                    inner.action.insert(item.key, bucket);
                }
                Scope::Browser => {
                    inner.browser.insert(item.key, bucket);
                }
                Scope::Command => {
                    inner.command.insert(item.key, bucket);
                }
                Scope::Vm => {
                    inner.vms.insert(item.key, bucket);
                }
                Scope::Global => inner.global = bucket,
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.tracked_buckets()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manual_limiter(vm: u32, global: u32) -> (ManualClock, ExecutionRateLimiter) {
        let clock = ManualClock::new(Instant::now());
        let limiter = ExecutionRateLimiter::with_clock(vm, global, Arc::new(clock.clone()));
        (clock, limiter)
    }

    #[test]
    fn burst_is_accepted_then_retry_after_then_refilled() {
        let (clock, limiter) = manual_limiter(60, 600);
        let vm = Uuid::new_v4();
        // Human action: 30/min, burst 10. One token takes 2 s to refill.
        for i in 0..10 {
            assert!(
                limiter
                    .consume(
                        "user:a",
                        RateProfile::Human,
                        CounterKind::Action,
                        &[vm],
                        1,
                        1
                    )
                    .is_ok(),
                "burst request {i}"
            );
        }
        let retry = limiter
            .consume(
                "user:a",
                RateProfile::Human,
                CounterKind::Action,
                &[vm],
                1,
                1,
            )
            .unwrap_err();
        assert_eq!(retry, 2, "Retry-After rounds the 2 s refill up");
        clock.advance(Duration::from_secs(retry));
        assert!(
            limiter
                .consume(
                    "user:a",
                    RateProfile::Human,
                    CounterKind::Action,
                    &[vm],
                    1,
                    1
                )
                .is_ok(),
            "accepted after Retry-After"
        );
    }

    #[test]
    fn buckets_are_independent_per_key() {
        let (_clock, limiter) = manual_limiter(60, 600);
        let vm = Uuid::new_v4();
        for _ in 0..10 {
            limiter
                .consume(
                    "token:a",
                    RateProfile::Human,
                    CounterKind::Action,
                    &[vm],
                    1,
                    1,
                )
                .unwrap();
        }
        assert!(limiter
            .consume(
                "token:a",
                RateProfile::Human,
                CounterKind::Action,
                &[vm],
                1,
                1
            )
            .is_err());
        assert!(limiter
            .consume(
                "token:b",
                RateProfile::Human,
                CounterKind::Action,
                &[vm],
                1,
                1
            )
            .is_ok());
    }

    #[test]
    fn global_cap_wins_over_a_large_profile_burst() {
        let (_clock, limiter) = manual_limiter(60, 2);
        let vm = Uuid::new_v4();
        for i in 0..2 {
            assert!(
                limiter
                    .consume(
                        "token:batch",
                        RateProfile::Batch,
                        CounterKind::Action,
                        &[vm],
                        1,
                        1
                    )
                    .is_ok(),
                "request {i}"
            );
        }
        let retry = limiter
            .consume(
                "token:batch",
                RateProfile::Batch,
                CounterKind::Action,
                &[vm],
                1,
                1,
            )
            .unwrap_err();
        assert_eq!(retry, 30, "2/min → one token every 30 s");
    }

    #[test]
    fn exhausting_command_leaves_action_available() {
        let (_clock, limiter) = manual_limiter(60, 600);
        let vm = Uuid::new_v4();
        // Agent command: 20/min, burst 5.
        for _ in 0..5 {
            limiter
                .consume(
                    "token:agent",
                    RateProfile::Agent,
                    CounterKind::Command,
                    &[vm],
                    1,
                    1,
                )
                .unwrap();
        }
        assert!(limiter
            .consume(
                "token:agent",
                RateProfile::Agent,
                CounterKind::Command,
                &[vm],
                1,
                1
            )
            .is_err());
        assert!(limiter
            .consume(
                "token:agent",
                RateProfile::Agent,
                CounterKind::Action,
                &[vm],
                1,
                1
            )
            .is_ok());
    }

    #[test]
    fn per_vm_cap_is_shared_across_principals() {
        let (_clock, limiter) = manual_limiter(2, 600);
        let vm = Uuid::new_v4();
        assert!(limiter
            .consume(
                "token:a",
                RateProfile::Agent,
                CounterKind::Action,
                &[vm],
                1,
                1
            )
            .is_ok());
        assert!(limiter
            .consume(
                "token:b",
                RateProfile::Agent,
                CounterKind::Action,
                &[vm],
                1,
                1
            )
            .is_ok());
        assert!(limiter
            .consume(
                "token:c",
                RateProfile::Agent,
                CounterKind::Action,
                &[vm],
                1,
                1
            )
            .is_err());
    }

    #[test]
    fn a_refusal_consumes_nothing() {
        let (_clock, limiter) = manual_limiter(1, 600);
        let vm1 = Uuid::new_v4();
        limiter
            .consume(
                "token:a",
                RateProfile::Human,
                CounterKind::Action,
                &[vm1],
                1,
                1,
            )
            .unwrap();
        // `a` is now over the VM cap on vm1; its profile budget must stay intact.
        assert!(limiter
            .consume(
                "token:a",
                RateProfile::Human,
                CounterKind::Action,
                &[vm1],
                1,
                1
            )
            .is_err());
        for _ in 0..9 {
            let vm = Uuid::new_v4();
            limiter
                .consume(
                    "token:a",
                    RateProfile::Human,
                    CounterKind::Action,
                    &[vm],
                    1,
                    1,
                )
                .unwrap();
        }
        let fresh = Uuid::new_v4();
        assert!(
            limiter
                .consume(
                    "token:a",
                    RateProfile::Human,
                    CounterKind::Action,
                    &[fresh],
                    1,
                    1
                )
                .is_err(),
            "the failed vm request must not have spent a profile token"
        );
    }

    #[test]
    fn profile_and_global_costs_are_spent_atomically() {
        let (_clock, limiter) = manual_limiter(60, 3);
        // Spend 2 global tokens (1 left) and 9 profile tokens (1 left).
        assert!(limiter
            .consume("user:a", RateProfile::Human, CounterKind::Action, &[], 0, 2)
            .is_ok());
        for _ in 0..9 {
            assert!(limiter
                .consume("user:a", RateProfile::Human, CounterKind::Action, &[], 1, 0)
                .is_ok());
        }
        // The global bucket only has one token left: the next call is refused
        // and must not spend the last profile token.
        assert!(limiter
            .consume("user:a", RateProfile::Human, CounterKind::Action, &[], 1, 2)
            .is_err());
        assert!(limiter
            .consume("user:a", RateProfile::Human, CounterKind::Action, &[], 1, 1)
            .is_ok());
    }
}
