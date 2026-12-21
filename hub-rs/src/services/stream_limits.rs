//! Caps on long-lived streaming responses: the dashboard SSE feed
//! (`GET /api/events`) and the task-wait long-poll (`GET /api/tasks/{id}/wait`).
//!
//! Slots are RAII: a permit decrements its counters from `Drop`, so a client
//! disconnect, a cancelled handler or a panic always gives the slot back.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Dashboard SSE streams allowed per user.
pub const MAX_EVENT_STREAMS_PER_USER: usize = 5;
/// `GET /api/tasks/{id}/wait` calls allowed per user.
pub const MAX_TASK_WAITS_PER_USER: usize = 20;
/// Active long-lived streams across all users and kinds.
pub const MAX_TOTAL_STREAMS: usize = 200;
/// Value of `Retry-After` on a 429 from the stream limiter.
pub const STREAM_RETRY_AFTER_SECONDS: u64 = 60;
/// How often a live stream re-checks its token and account.
pub const STREAM_RECHECK_SECONDS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    EventStream,
    TaskWait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimitError {
    pub retry_after_seconds: u64,
}

#[derive(Debug, Default)]
struct Inner {
    total: usize,
    event_streams: HashMap<String, usize>,
    task_waits: HashMap<String, usize>,
}

/// Shared limiter held by the route state.
#[derive(Debug, Default)]
pub struct StreamLimits {
    inner: Mutex<Inner>,
}

/// An acquired stream slot. Dropping or panicking releases it.
#[derive(Debug)]
pub struct StreamPermit {
    limits: Arc<StreamLimits>,
    user: String,
    kind: StreamKind,
}

impl StreamLimits {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve one slot for `user`, or refuse with the retry delay when the
    /// per-user or global cap is reached.
    pub fn try_acquire(
        self: &Arc<Self>,
        user: &str,
        kind: StreamKind,
    ) -> Result<StreamPermit, StreamLimitError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (current, cap) = match kind {
            StreamKind::EventStream => (
                inner.event_streams.get(user).copied().unwrap_or(0),
                MAX_EVENT_STREAMS_PER_USER,
            ),
            StreamKind::TaskWait => (
                inner.task_waits.get(user).copied().unwrap_or(0),
                MAX_TASK_WAITS_PER_USER,
            ),
        };
        if current >= cap || inner.total >= MAX_TOTAL_STREAMS {
            return Err(StreamLimitError {
                retry_after_seconds: STREAM_RETRY_AFTER_SECONDS,
            });
        }
        inner.total += 1;
        let map = match kind {
            StreamKind::EventStream => &mut inner.event_streams,
            StreamKind::TaskWait => &mut inner.task_waits,
        };
        *map.entry(user.to_owned()).or_insert(0) += 1;
        drop(inner);
        Ok(StreamPermit {
            limits: Arc::clone(self),
            user: user.to_owned(),
            kind,
        })
    }

    pub fn active_total(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    pub fn active_for(&self, user: &str, kind: StreamKind) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match kind {
            StreamKind::EventStream => inner.event_streams.get(user).copied().unwrap_or(0),
            StreamKind::TaskWait => inner.task_waits.get(user).copied().unwrap_or(0),
        }
    }
}

impl StreamPermit {
    pub fn kind(&self) -> StreamKind {
        self.kind
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let mut inner = self.limits.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.total = inner.total.saturating_sub(1);
        let map = match self.kind {
            StreamKind::EventStream => &mut inner.event_streams,
            StreamKind::TaskWait => &mut inner.task_waits,
        };
        if let Some(count) = map.get_mut(&self.user) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.user);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_user_event_stream_cap_is_five() {
        let limits = Arc::new(StreamLimits::new());
        let permits: Vec<_> = (0..MAX_EVENT_STREAMS_PER_USER)
            .map(|_| {
                limits
                    .try_acquire("alice", StreamKind::EventStream)
                    .expect("under cap")
            })
            .collect();
        let err = limits
            .try_acquire("alice", StreamKind::EventStream)
            .unwrap_err();
        assert_eq!(err.retry_after_seconds, STREAM_RETRY_AFTER_SECONDS);
        // Another user has an independent budget.
        assert!(limits.try_acquire("bob", StreamKind::EventStream).is_ok());
        drop(permits);
        assert!(limits.try_acquire("alice", StreamKind::EventStream).is_ok());
    }

    #[test]
    fn per_user_task_wait_cap_is_twenty() {
        let limits = Arc::new(StreamLimits::new());
        let permits: Vec<_> = (0..MAX_TASK_WAITS_PER_USER)
            .map(|_| {
                limits
                    .try_acquire("alice", StreamKind::TaskWait)
                    .expect("under cap")
            })
            .collect();
        assert!(limits.try_acquire("alice", StreamKind::TaskWait).is_err());
        drop(permits);
        assert!(limits.try_acquire("alice", StreamKind::TaskWait).is_ok());
    }

    #[test]
    fn global_stream_cap_is_two_hundred() {
        let limits = Arc::new(StreamLimits::new());
        let mut permits = Vec::new();
        for user in 0..(MAX_TOTAL_STREAMS / MAX_EVENT_STREAMS_PER_USER) {
            for _ in 0..MAX_EVENT_STREAMS_PER_USER {
                permits.push(
                    limits
                        .try_acquire(&format!("user-{user}"), StreamKind::EventStream)
                        .expect("under total cap"),
                );
            }
        }
        assert_eq!(limits.active_total(), MAX_TOTAL_STREAMS);
        let err = limits
            .try_acquire("one-more", StreamKind::EventStream)
            .unwrap_err();
        assert_eq!(err.retry_after_seconds, STREAM_RETRY_AFTER_SECONDS);
        permits.pop();
        assert!(limits
            .try_acquire("one-more", StreamKind::EventStream)
            .is_ok());
    }

    #[test]
    fn permits_release_on_panic() {
        let limits = Arc::new(StreamLimits::new());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _permit = limits
                .try_acquire("alice", StreamKind::EventStream)
                .unwrap();
            panic!("boom");
        }));
        assert!(result.is_err());
        assert_eq!(limits.active_total(), 0);
        assert_eq!(limits.active_for("alice", StreamKind::EventStream), 0);
    }
}
