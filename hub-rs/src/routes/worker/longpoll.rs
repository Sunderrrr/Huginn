//! The task hand-out: `GET /api/worker/tasks/next` and the event-driven
//! long-poll state machine behind it.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{OriginalUri, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::models::task::Task;
use crate::models::TaskType;
use crate::services::task_events::TaskEvents;

use super::{current_worker, db_err, enforce_tls, WorkerState, MAX_WAIT_SECONDS};

/// `WorkerTask` — a task as handed to a worker for execution.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerTask {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub task_type: TaskType,
    pub action_name: Option<String>,
    pub payload: serde_json::Value,
    // Legacy workers ignore this unknown field (their Task has no deny_unknown_fields).
    pub attempt: i32,
}

impl From<Task> for WorkerTask {
    fn from(task: Task) -> Self {
        Self {
            id: task.id,
            task_type: task.task_type,
            action_name: task.action_name,
            payload: task.payload,
            attempt: task.retries,
        }
    }
}

/// Query for `GET /tasks/next` (`wait` defaults to 0.0, like the Python
/// handler's signature).
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct NextTaskQuery {
    #[serde(default)]
    pub wait: f64,
}

/// `GET /api/worker/tasks/next` — hand the worker its next queued task.
///
/// With `wait>0` this long-polls: if the queue is empty it parks on the
/// in-process queue event (`services::task_events`) that fires the moment a
/// task for this VM becomes claimable, so pickup is instant and idle workers
/// cost zero database queries. After `wait` seconds (capped at
/// [`MAX_WAIT_SECONDS`]) without a task, `null` is returned.
///
/// Subscribe before the first claim so a task committed in the gap still wakes
/// us. If several workers of the same VM are parked, every wake re-claims and
/// `claim_next_task` (`FOR UPDATE SKIP LOCKED`) stays the transactional
/// arbiter: the first claim wins, the others find nothing and re-park.
pub(super) async fn next_task(
    State(state): State<WorkerState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    query: Result<Query<NextTaskQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<impl IntoResponse, ApiError> {
    enforce_tls(&headers, &uri, &state.config)?;
    let vm = current_worker(&state, &headers).await?;
    let query = query.map_err(|e| ApiError::unprocessable_entity(e.body_text()))?;
    let wait = clamp_wait(query.wait);

    // The long-poll records the heartbeat up front (Python sets
    // `vm.last_heartbeat_at` and commits the session inside the loop).
    if crate::models::vm::update_heartbeat(&state.pool, vm.id, Utc::now())
        .await
        .map_err(db_err)?
        .is_none()
    {
        return Err(ApiError::forbidden("worker not approved"));
    }

    let vm_id = vm.id;
    let pending_max_age_hours = state.config.pending_task_max_age_hours;
    let shutdown = state.shutdown.subscribe();
    let task = long_poll_with_shutdown(
        &state.events,
        &vm_id.to_string(),
        Duration::from_secs_f64(wait),
        Duration::from_secs_f64(MAX_WAIT_SECONDS),
        shutdown,
        || {
            let pool = state.pool.clone();
            let events = Arc::clone(&state.events);
            let bus = Arc::clone(&state.bus);
            async move {
                loop {
                    let outcome = crate::models::task::claim_next_task_with_max_age(
                        &pool,
                        vm_id,
                        pending_max_age_hours,
                    )
                    .await
                    .map_err(db_err)?;
                    if !outcome.cancelled.is_empty() {
                        if let Some(audit) = notify_and_spawn_cancelled_audits(
                            &pool,
                            &events,
                            &bus,
                            vm_id,
                            &outcome.cancelled,
                            outcome.more,
                        ) {
                            if let Err(e) = audit.await {
                                tracing::error!(error = %e, "task_cancelled audit batch failed");
                            }
                        }
                    }
                    if let Some(task) = outcome.task {
                        break Ok(Some(task));
                    }
                    if !outcome.more {
                        break Ok(None);
                    }
                }
            }
        },
    )
    .await?;

    Ok(Json(task.map(WorkerTask::from)))
}

/// Wake the cancelled tasks' waiters and dashboard immediately, then write the
/// batch's audit entries in a detached task. When another claim batch follows,
/// wait for this batch's audit task so only one batch audits at a time.
fn notify_and_spawn_cancelled_audits(
    pool: &sqlx::PgPool,
    events: &Arc<TaskEvents>,
    bus: &Arc<crate::routes::fleet::events::EventBus>,
    vm_id: Uuid,
    cancelled: &[crate::models::task::CancelledTask],
    more: bool,
) -> Option<tokio::task::JoinHandle<()>> {
    for cancelled in cancelled {
        events.notify(&cancelled.id.to_string());
    }
    bus.publish_hint("tasks");

    let entries: Vec<(Uuid, crate::models::audit::AuditNew)> = cancelled
        .iter()
        .map(|cancelled| {
            let mut entry = crate::models::audit::AuditNew::new(
                crate::models::ActorType::System,
                "system",
                "task_cancelled",
            );
            entry.vm_id = Some(vm_id);
            entry.detail = serde_json::json!({
                "task_id": cancelled.id.to_string(),
                "reason": cancelled.reason,
            });
            (cancelled.id, entry)
        })
        .collect();
    let pool = pool.clone();
    let audit = tokio::spawn(async move {
        for (task_id, entry) in entries {
            if let Err(e) = crate::routes::fleet::audit::record(&pool, entry).await {
                tracing::error!(
                    task_id = %task_id,
                    error = %e,
                    "task_cancelled audit append failed"
                );
            }
        }
    });
    if more {
        Some(audit)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// The event-driven long-poll (testable state machine)
// ---------------------------------------------------------------------------

/// Hand out the next task for `vm_id`, parking up to `min(wait, max_wait)` on
/// the queue wake when the queue is empty. Returns `None` when the wait
/// expires without a claimable task.
///
/// `claim` is the transactional arbiter (e.g. `models::task::claim_next_task`):
/// it is called once up front and again after every wake. It runs its own short
/// transaction, so the read snapshot is dropped between checks — the reason the
/// Python loop calls `session.commit()` before parking.
pub(crate) async fn long_poll<T, F, Fut>(
    events: &Arc<TaskEvents>,
    vm_id: &str,
    wait: Duration,
    max_wait: Duration,
    claim: F,
) -> Result<Option<T>, ApiError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>, ApiError>>,
{
    long_poll_inner(events, vm_id, wait, max_wait, None, claim).await
}

/// Like [`long_poll`], but returns `None` as soon as the shared shutdown
/// signal fires so a graceful server stop does not park a worker connection.
pub(crate) async fn long_poll_with_shutdown<T, F, Fut>(
    events: &Arc<TaskEvents>,
    vm_id: &str,
    wait: Duration,
    max_wait: Duration,
    shutdown: crate::services::shutdown::ShutdownSignal,
    claim: F,
) -> Result<Option<T>, ApiError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>, ApiError>>,
{
    long_poll_inner(events, vm_id, wait, max_wait, Some(shutdown), claim).await
}

async fn long_poll_inner<T, F, Fut>(
    events: &Arc<TaskEvents>,
    vm_id: &str,
    wait: Duration,
    max_wait: Duration,
    shutdown: Option<crate::services::shutdown::ShutdownSignal>,
    mut claim: F,
) -> Result<Option<T>, ApiError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>, ApiError>>,
{
    if shutdown
        .as_ref()
        .is_some_and(crate::services::shutdown::ShutdownSignal::is_shutting_down)
    {
        return Ok(None);
    }
    // Subscribe and register BEFORE the first claim so a task committed in
    // the gap still wakes us instead of stalling until the wait elapses. A
    // newer long-poll for the same VM replaces this one: parked polls return
    // `None` right away, while an in-flight claim still delivers its task (no
    // claimed task is ever lost to the replacement).
    let wake = events.subscribe_queue(vm_id);
    let mut poll = events.register_queue_poll(vm_id);
    let mut task = claim().await?;
    if shutdown
        .as_ref()
        .is_some_and(crate::services::shutdown::ShutdownSignal::is_shutting_down)
    {
        return Ok(task);
    }
    let deadline = Instant::now() + wait.min(max_wait);
    while task.is_none() {
        if poll.is_cancelled()
            || shutdown
                .as_ref()
                .is_some_and(crate::services::shutdown::ShutdownSignal::is_shutting_down)
        {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let woke = tokio::select! {
            biased;
            _ = poll.cancelled() => false,
            _ = async {
                match &shutdown {
                    Some(signal) => signal.wait().await,
                    None => std::future::pending::<()>().await,
                }
            } => false,
            woken = wake.wait(remaining) => woken,
        };
        if !woke {
            break; // timed out, replaced by a newer long-poll, or shutting down
        }
        wake.clear(); // consume this wake round, like `wake.clear()` in Python
        task = claim().await?;
    }
    drop(poll); // unregister
    drop(wake); // unsubscribe (Python's `finally: unsubscribe_queue`)
    Ok(task)
}

/// `min(wait, MAX_WAIT_SECONDS)`, clamped to a sane non-negative value so a
/// negative/NaN `wait` degrades to "claim once" instead of panicking.
fn clamp_wait(wait: f64) -> f64 {
    if !wait.is_finite() {
        return 0.0;
    }
    wait.clamp(0.0, MAX_WAIT_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::super::router;
    use super::super::testing::*;
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use tower::ServiceExt;

    async fn wait_for_audit_rows(pool: &sqlx::PgPool, expected: i64, limit: Duration) {
        let deadline = Instant::now() + limit;
        loop {
            let (count,): (i64,) = sqlx::query_as(
                "SELECT count(*) FROM audit_log WHERE event_type = 'task_cancelled'",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if count >= expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "expected {expected} task_cancelled audit rows, saw {count} after {limit:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // ---- long-poll state machine -------------------------------------------

    fn no_error<T>(
        value: Option<T>,
    ) -> impl FnMut() -> std::future::Ready<Result<Option<T>, ApiError>> {
        let mut value = Some(value);
        move || std::future::ready(Ok(value.take().flatten()))
    }

    #[tokio::test]
    async fn long_poll_claims_once_when_a_task_is_available() {
        let events = TaskEvents::new();
        let claims = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = long_poll(
            &events,
            "vm-1",
            Duration::from_secs(5),
            Duration::from_secs(5),
            {
                let claims = Arc::clone(&claims);
                move || {
                    claims.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async move { Ok(Some("task")) }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(task, Some("task"));
        assert_eq!(claims.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn long_poll_wakes_on_queue_event_and_reclaims() {
        let events = TaskEvents::new();
        let queue = Arc::new(std::sync::Mutex::new(None::<&'static str>));
        let claims = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let driver = {
            let events = Arc::clone(&events);
            let queue = Arc::clone(&queue);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                // The task becomes visible with its COMMIT, then the wake fires
                // (notify_queue_on_commit discipline).
                *queue.lock().unwrap() = Some("task");
                events.notify_queue("vm-1");
            })
        };

        let task = long_poll(
            &events,
            "vm-1",
            Duration::from_secs(5),
            Duration::from_secs(5),
            {
                let queue = Arc::clone(&queue);
                let claims = Arc::clone(&claims);
                move || {
                    let n = claims.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let queue = Arc::clone(&queue);
                    // First claim misses (the task is not committed yet) — the
                    // wake is what makes it claimable.
                    async move {
                        Ok(if n == 0 {
                            None
                        } else {
                            queue.lock().unwrap().take()
                        })
                    }
                }
            },
        )
        .await
        .unwrap();

        driver.await.unwrap();
        assert_eq!(task, Some("task"));
        assert_eq!(
            claims.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "claim after the wake"
        );
    }

    #[tokio::test]
    async fn long_poll_returns_none_promptly_on_shutdown() {
        let events = TaskEvents::new();
        let shutdown = crate::services::shutdown::Shutdown::new();
        let signal = shutdown.subscribe();
        let started = Instant::now();
        let events_for_task = Arc::clone(&events);
        let waiter = tokio::spawn(async move {
            long_poll_with_shutdown(
                &events_for_task,
                "vm-shutdown",
                Duration::from_secs(25),
                Duration::from_secs(25),
                signal,
                move || std::future::ready(Ok(None::<&str>)),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown.trigger();
        let result = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("long-poll must return promptly on shutdown")
            .unwrap()
            .unwrap();
        assert!(result.is_none(), "the long-poll returns null on shutdown");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn long_poll_returns_a_task_claimed_during_shutdown() {
        let events = TaskEvents::new();
        let shutdown = crate::services::shutdown::Shutdown::new();
        let signal = shutdown.subscribe();
        let shutdown_for_claim = shutdown.clone();
        let task = long_poll_with_shutdown(
            &events,
            "vm-claim-shutdown",
            Duration::from_secs(5),
            Duration::from_secs(5),
            signal,
            move || {
                let shutdown = shutdown_for_claim.clone();
                async move {
                    shutdown.trigger();
                    Ok(Some("task"))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(task, Some("task"));
    }

    #[tokio::test]
    async fn long_poll_times_out_with_none() {
        let events = TaskEvents::new();
        let claims = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let started = Instant::now();
        let task: Option<&str> = long_poll(
            &events,
            "vm-1",
            Duration::from_millis(50),
            Duration::from_millis(50),
            {
                let claims = Arc::clone(&claims);
                move || {
                    claims.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async move { Ok(None) }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(task, None);
        assert!(
            started.elapsed() >= Duration::from_millis(50),
            "parks the full wait"
        );
        assert_eq!(claims.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn long_poll_caps_the_wait_at_max_wait() {
        let events = TaskEvents::new();
        let started = Instant::now();
        let task: Option<&str> = long_poll(
            &events,
            "vm-1",
            Duration::from_secs(3600), // asks for an hour...
            Duration::from_millis(50), // ...but is capped
            no_error(None),
        )
        .await
        .unwrap();
        assert_eq!(task, None);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "returns at the cap"
        );
    }

    #[tokio::test]
    async fn long_poll_with_zero_wait_claims_exactly_once() {
        let events = TaskEvents::new();
        let claims = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task: Option<&str> = long_poll(&events, "vm-1", Duration::ZERO, Duration::ZERO, {
            let claims = Arc::clone(&claims);
            move || {
                claims.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move { Ok(None) }
            }
        })
        .await
        .unwrap();
        assert_eq!(task, None);
        assert_eq!(claims.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_new_long_poll_replaces_the_parked_one_without_losing_a_task() {
        let events = TaskEvents::new();
        let old = {
            let events = Arc::clone(&events);
            tokio::spawn(async move {
                long_poll(
                    &events,
                    "vm-1",
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    || async { Ok(None::<&'static str>) },
                )
                .await
            })
        };
        // Wait until the old poll is parked.
        for _ in 0..200 {
            if events.waiter_counts().1 >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let started = Instant::now();
        let new = {
            let events = Arc::clone(&events);
            tokio::spawn(async move {
                long_poll(
                    &events,
                    "vm-1",
                    Duration::from_millis(100),
                    Duration::from_millis(100),
                    || async { Ok(None::<&'static str>) },
                )
                .await
            })
        };
        let old_result = tokio::time::timeout(Duration::from_millis(500), old)
            .await
            .expect("the replaced poll must answer immediately")
            .unwrap()
            .unwrap();
        assert_eq!(old_result, None);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "old poll did not wait for its timeout"
        );
        let new_result = new.await.unwrap().unwrap();
        assert_eq!(new_result, None);
    }

    #[tokio::test]
    async fn replacing_a_parked_poll_hands_the_new_task_to_the_new_poll() {
        let events = TaskEvents::new();
        let queue = Arc::new(std::sync::Mutex::new(None::<&'static str>));
        let old = {
            let events = Arc::clone(&events);
            let queue = Arc::clone(&queue);
            tokio::spawn(async move {
                long_poll(
                    &events,
                    "vm-1",
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    move || {
                        let queue = Arc::clone(&queue);
                        async move { Ok(queue.lock().unwrap().take()) }
                    },
                )
                .await
            })
        };
        for _ in 0..200 {
            if events.waiter_counts().1 >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let new = {
            let events = Arc::clone(&events);
            let queue = Arc::clone(&queue);
            tokio::spawn(async move {
                long_poll(
                    &events,
                    "vm-1",
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    move || {
                        let queue = Arc::clone(&queue);
                        async move { Ok(queue.lock().unwrap().take()) }
                    },
                )
                .await
            })
        };
        let old_result = tokio::time::timeout(Duration::from_millis(500), old)
            .await
            .expect("replaced poll returns immediately")
            .unwrap()
            .unwrap();
        assert_eq!(old_result, None, "the replaced poll takes no task");
        *queue.lock().unwrap() = Some("task");
        events.notify_queue("vm-1");
        let new_result = tokio::time::timeout(Duration::from_millis(500), new)
            .await
            .expect("new poll is woken")
            .unwrap()
            .unwrap();
        assert_eq!(
            new_result,
            Some("task"),
            "the task is not lost by the replacement"
        );
    }

    #[tokio::test]
    async fn concurrent_long_polls_never_double_deliver_a_task() {
        // Two workers of one VM poll at once over a single queued task: the
        // claim is the transactional arbiter, so exactly one gets it.
        let events = TaskEvents::new();
        let queue = Arc::new(std::sync::Mutex::new(Some("task")));

        let poll = {
            let events = Arc::clone(&events);
            let queue = Arc::clone(&queue);
            move || {
                let events = Arc::clone(&events);
                let queue = Arc::clone(&queue);
                tokio::spawn(async move {
                    long_poll(
                        &events,
                        "vm-1",
                        Duration::from_millis(200),
                        Duration::from_millis(200),
                        {
                            let queue = Arc::clone(&queue);
                            move || {
                                let queue = Arc::clone(&queue);
                                async move { Ok(queue.lock().unwrap().take()) }
                            }
                        },
                    )
                    .await
                })
            }
        };

        let (a, b) = tokio::join!(poll(), poll());
        let results = [a.unwrap(), b.unwrap()];
        let winners = results
            .iter()
            .filter(|r| r.as_ref().unwrap().is_some())
            .count();
        assert_eq!(winners, 1, "exactly one worker receives the task");
    }

    #[tokio::test]
    async fn tasks_next_requires_credentials() {
        let app = router(test_state(false));
        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/worker/tasks/next?wait=1")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn clamp_wait_needs_no_awkward_values() {
        assert_eq!(clamp_wait(0.0), 0.0);
        assert_eq!(clamp_wait(5.0), 5.0);
        assert_eq!(clamp_wait(1_000.0), MAX_WAIT_SECONDS);
        assert_eq!(clamp_wait(-3.0), 0.0);
        assert_eq!(clamp_wait(f64::NAN), 0.0);
    }

    #[tokio::test]
    async fn next_task_cancels_unauthorized_task_wakes_waiters_and_audits() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let config = crate::config::Config {
            require_tls: false,
            ..crate::config::Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        let secret = "s3cret";
        let mut vm_new =
            crate::models::vm::VmNew::new("worker-cancel", crate::models::WorkerArch::Amd64);
        vm_new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, vm_new).await.expect("vm");
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");
        // The VM is in whitelist mode, so a queued free command must be
        // cancelled at claim time.
        let task = crate::models::task::create_command_task(
            &pool,
            crate::models::task::CommandTaskNew {
                vm_id: vm.id,
                command: "id".into(),
                timeout_seconds: 60,
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .expect("task");

        let mut rx = state.bus.subscribe();

        let events = state.events.clone();
        let pool_wait = pool.clone();
        let task_id = task.id;
        let waiter = tokio::spawn(async move {
            crate::routes::fleet::tasks::wait_for_task_row(
                &events,
                task_id,
                Duration::from_secs(5),
                move || {
                    let pool = pool_wait.clone();
                    async move {
                        crate::models::task::get_by_id(&pool, task_id)
                            .await
                            .ok()
                            .flatten()
                    }
                },
                |t: &Task| t.status.is_terminal(),
            )
            .await
        });
        for _ in 0..200 {
            if state.events.waiter_counts().0 > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            state.events.waiter_counts().0 > 0,
            "waiter subscribed before the claim"
        );

        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/worker/tasks/next?wait=0")
            .header("x-forwarded-proto", "https")
            .header("x-worker-id", vm.id.to_string())
            .header("x-worker-secret", secret)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await, serde_json::json!(null));

        let waited = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("wait_for_terminal finished")
            .unwrap()
            .expect("task row");
        assert_eq!(waited.status, crate::models::TaskStatus::Cancelled);
        assert!(waited
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with("cancelled: ")));
        assert!(waited.finished_at.is_some());

        wait_for_audit_rows(&pool, 1, Duration::from_secs(10)).await;
        let (actor_type, vm_id, detail): (String, Option<Uuid>, serde_json::Value) =
            sqlx::query_as(
                "SELECT actor_type::text, vm_id, detail FROM audit_log \
             WHERE event_type = 'task_cancelled'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(actor_type, "system");
        assert_eq!(vm_id, Some(vm.id));
        assert_eq!(detail["task_id"], task.id.to_string());
        assert!(detail["reason"].as_str().is_some_and(|r| !r.is_empty()));

        let hint = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("dashboard hint published")
            .unwrap();
        assert_eq!(hint, serde_json::json!({"type": "tasks"}));
    }

    #[tokio::test]
    async fn next_task_claims_past_many_cancelled_tasks_in_one_call() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let config = crate::config::Config {
            require_tls: false,
            ..crate::config::Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        let secret = "s3cret-batch";
        let mut vm_new =
            crate::models::vm::VmNew::new("worker-batch", crate::models::WorkerArch::Amd64);
        vm_new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, vm_new).await.expect("vm");
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");

        for i in 0..120 {
            crate::models::task::create_command_task(
                &pool,
                crate::models::task::CommandTaskNew {
                    vm_id: vm.id,
                    command: format!("id {i}"),
                    timeout_seconds: 60,
                    created_by: "system".into(),
                    idempotency_key: None,
                },
            )
            .await
            .expect("stale task");
        }
        sqlx::query("UPDATE tasks SET created_at = now() - interval '1 hour'")
            .execute(&pool)
            .await
            .expect("age stale tasks");
        let valid = crate::models::task::create_action_task(
            &pool,
            crate::models::task::ActionTaskNew {
                vm_id: vm.id,
                action_name: "status".into(),
                params: serde_json::json!({}),
                timeout_seconds: 60,
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .expect("valid task");

        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/worker/tasks/next?wait=0")
            .header("x-forwarded-proto", "https")
            .header("x-worker-id", vm.id.to_string())
            .header("x-worker-secret", secret)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["id"], serde_json::json!(valid.id.to_string()));

        wait_for_audit_rows(&pool, 120, Duration::from_secs(10)).await;
        let (audit_count, distinct_tasks): (i64, i64) = sqlx::query_as(
            "SELECT count(*), count(DISTINCT detail->>'task_id') FROM audit_log \
             WHERE event_type = 'task_cancelled'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 120, "each cancelled task is audited");
        assert_eq!(distinct_tasks, 120, "one audit entry per cancelled task");

        let (cancelled_count,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tasks WHERE status = 'cancelled'::task_status")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(cancelled_count, 120);
    }

    #[tokio::test]
    async fn next_task_cancelled_audits_and_wake_survive_a_disconnect() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let config = crate::config::Config {
            require_tls: false,
            ..crate::config::Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        let secret = "s3cret-detached";
        let mut vm_new =
            crate::models::vm::VmNew::new("worker-detached", crate::models::WorkerArch::Amd64);
        vm_new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, vm_new).await.expect("vm");
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");

        let mut task_ids = Vec::new();
        for i in 0..3 {
            let task = crate::models::task::create_command_task(
                &pool,
                crate::models::task::CommandTaskNew {
                    vm_id: vm.id,
                    command: format!("id {i}"),
                    timeout_seconds: 60,
                    created_by: "system".into(),
                    idempotency_key: None,
                },
            )
            .await
            .expect("stale task");
            task_ids.push(task.id);
        }

        let waiter = state.events.subscribe_task(&task_ids[0].to_string());
        let mut waiter_task =
            tokio::spawn(async move { waiter.wait(Duration::from_secs(10)).await });

        let mut blocker = pool.begin().await.expect("begin lock tx");
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(crate::models::audit::AUDIT_LOCK_KEY)
            .execute(&mut *blocker)
            .await
            .expect("hold audit lock");

        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/worker/tasks/next?wait=0")
            .header("x-forwarded-proto", "https")
            .header("x-worker-id", vm.id.to_string())
            .header("x-worker-secret", secret)
            .body(Body::empty())
            .unwrap();
        let request_task = tokio::spawn(async move { app.oneshot(request).await });

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (cancelled_count,): (i64,) = sqlx::query_as(
                "SELECT count(*) FROM tasks WHERE status = 'cancelled'::task_status",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if cancelled_count == 3 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected 3 cancelled tasks, saw {cancelled_count}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let woken = tokio::time::timeout(Duration::from_secs(12), &mut waiter_task)
            .await
            .expect("client waiter finished")
            .unwrap();
        assert!(woken, "client was woken for the cancelled task");

        let (audit_count,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM audit_log WHERE event_type = 'task_cancelled'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audit_count, 0, "audit must wait for the audit lock");

        // With wait=0 the request may already be done here; the audit is detached.
        request_task.abort();
        let _ = request_task.await;
        blocker.rollback().await.expect("release audit lock");

        wait_for_audit_rows(&pool, 3, Duration::from_secs(10)).await;
    }

    #[tokio::test]
    async fn next_task_returns_without_waiting_for_the_audit_lock() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let config = crate::config::Config {
            require_tls: false,
            ..crate::config::Config::default()
        };
        let state = WorkerState::new(pool.clone(), config);
        let app = router(state.clone());

        let secret = "s3cret-no-wait";
        let mut vm_new =
            crate::models::vm::VmNew::new("worker-no-wait", crate::models::WorkerArch::Amd64);
        vm_new.worker_secret_hash = Some(state.security.hash_secret(secret));
        let vm = crate::models::vm::create(&pool, vm_new).await.expect("vm");
        crate::models::vm::approve(&pool, vm.id, None)
            .await
            .expect("approve")
            .expect("vm exists");

        crate::models::task::create_command_task(
            &pool,
            crate::models::task::CommandTaskNew {
                vm_id: vm.id,
                command: "id".into(),
                timeout_seconds: 60,
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .expect("stale task");
        sqlx::query("UPDATE tasks SET created_at = now() - interval '1 hour'")
            .execute(&pool)
            .await
            .expect("age stale task");
        let valid = crate::models::task::create_action_task(
            &pool,
            crate::models::task::ActionTaskNew {
                vm_id: vm.id,
                action_name: "status".into(),
                params: serde_json::json!({}),
                timeout_seconds: 60,
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .expect("valid task");

        let mut blocker = pool.begin().await.expect("begin lock tx");
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(crate::models::audit::AUDIT_LOCK_KEY)
            .execute(&mut *blocker)
            .await
            .expect("hold audit lock");

        let request = axum::http::Request::builder()
            .method("GET")
            .uri("/api/worker/tasks/next?wait=0")
            .header("x-forwarded-proto", "https")
            .header("x-worker-id", vm.id.to_string())
            .header("x-worker-secret", secret)
            .body(Body::empty())
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), app.oneshot(request))
            .await
            .expect("tasks/next must not wait for the audit lock")
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["id"], serde_json::json!(valid.id.to_string()));

        blocker.rollback().await.expect("release audit lock");
        wait_for_audit_rows(&pool, 1, Duration::from_secs(10)).await;
    }

    #[derive(Clone)]
    struct GracefulTestState {
        shutdown: crate::services::shutdown::Shutdown,
        events: Arc<TaskEvents>,
        bus: Arc<crate::routes::fleet::events::EventBus>,
    }

    async fn graceful_test_sse(
        axum::extract::State(state): axum::extract::State<GracefulTestState>,
    ) -> impl axum::response::IntoResponse {
        let stream = crate::routes::fleet::events::SseStream::start_with_shutdown(
            &state.bus,
            Duration::from_secs(60),
            state.shutdown.subscribe(),
        );
        (
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            axum::body::Body::from_stream(stream),
        )
    }

    async fn graceful_test_poll(
        axum::extract::State(state): axum::extract::State<GracefulTestState>,
    ) -> axum::Json<Option<u32>> {
        let signal = state.shutdown.subscribe();
        let events = Arc::clone(&state.events);
        let task = long_poll_with_shutdown(
            &events,
            "vm-graceful-test",
            Duration::from_secs(25),
            Duration::from_secs(25),
            signal,
            move || std::future::ready(Ok(None::<u32>)),
        )
        .await
        .ok()
        .flatten();
        axum::Json(task)
    }

    #[tokio::test]
    async fn graceful_shutdown_drains_an_open_sse_and_long_poll_within_eight_seconds() {
        let state = GracefulTestState {
            shutdown: crate::services::shutdown::Shutdown::new(),
            events: TaskEvents::new(),
            bus: Arc::new(crate::routes::fleet::events::EventBus::new_default()),
        };
        let app = axum::Router::new()
            .route("/sse", axum::routing::get(graceful_test_sse))
            .route("/poll", axum::routing::get(graceful_test_poll))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let shutdown_wait = state.shutdown.clone();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    shutdown_wait.wait().await;
                })
                .await
                .expect("serve");
        });

        let sse = tokio::spawn(async move {
            let response = reqwest::get(format!("http://{addr}/sse"))
                .await
                .expect("sse request");
            assert_eq!(response.status(), 200);
            let body = response.bytes().await.expect("sse body");
            assert!(String::from_utf8_lossy(&body).contains(": connected"));
        });
        let poll = tokio::spawn(async move {
            let response = reqwest::get(format!("http://{addr}/poll"))
                .await
                .expect("poll request");
            assert_eq!(response.status(), 200);
            response.json::<Option<u32>>().await.expect("poll json")
        });
        tokio::time::sleep(Duration::from_millis(150)).await;

        let started = Instant::now();
        state.shutdown.trigger();
        let poll_result = tokio::time::timeout(Duration::from_secs(8), poll)
            .await
            .expect("long-poll finishes on shutdown")
            .expect("poll task");
        assert!(poll_result.is_none(), "the long-poll returns null");
        tokio::time::timeout(Duration::from_secs(8), sse)
            .await
            .expect("SSE finishes on shutdown")
            .expect("sse task");
        tokio::time::timeout(Duration::from_secs(8), server)
            .await
            .expect("server drains on shutdown")
            .expect("server task");
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "graceful drain must finish within 8 seconds"
        );
    }
}
