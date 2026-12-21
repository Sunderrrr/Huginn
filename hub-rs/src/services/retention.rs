//! Task output and row retention.
//!
//! The background loop runs an hourly cleanup in batches of at most 500 rows.
//! Finished tasks lose their output, captures and browser steps after the
//! output retention window, and their rows are deleted after the longer task
//! retention window. Unfinished tasks and audit rows are never touched. The
//! first cleanup waits 24 hours after the first start of this version.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;

use crate::config::Config;
use crate::db::DbError;
use crate::models::audit::AuditNew;
use crate::models::enums::ActorType;

/// Maximum number of task rows touched by one cleanup batch.
pub const RETENTION_BATCH_LIMIT: i64 = 500;
/// Maximum number of batches processed by one cleanup sweep.
pub const RETENTION_MAX_BATCHES_PER_SWEEP: u32 = 20;
/// First cleanup waits this long after the first start of this version.
pub const FIRST_CLEANUP_DELAY_HOURS: i64 = 24;
/// Minimum time between two cleanup runs.
pub const CLEANUP_INTERVAL_HOURS: i64 = 1;

const TERMINAL_STATUSES: &str = "'succeeded'::task_status, 'failed'::task_status, \
    'timeout'::task_status, 'dead_letter'::task_status, 'cancelled'::task_status";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionConfig {
    pub task_output_days: i64,
    pub task_days: i64,
    pub browser_output_days: i64,
}

impl RetentionConfig {
    pub fn from_config(config: &Config) -> Self {
        Self {
            task_output_days: config.task_output_retention_days,
            task_days: config.task_retention_days,
            browser_output_days: config.browser_output_retention_days,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionAnnouncement {
    pub output_rows: i64,
    pub browser_output_rows: i64,
    pub task_rows: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RetentionReport {
    pub outputs_cleared: u64,
    pub browser_outputs_cleared: u64,
    pub tasks_deleted: u64,
}

impl RetentionReport {
    pub fn is_empty(&self) -> bool {
        self.outputs_cleared == 0 && self.browser_outputs_cleared == 0 && self.tasks_deleted == 0
    }
}

pub async fn init_first_start(
    pool: &PgPool,
    cfg: RetentionConfig,
) -> Result<Option<RetentionAnnouncement>, DbError> {
    init_first_start_at(pool, cfg, Utc::now()).await
}

/// Record the first start with this version, once, and report how many rows
/// the configured windows match at that moment.
pub async fn init_first_start_at(
    pool: &PgPool,
    cfg: RetentionConfig,
    now: DateTime<Utc>,
) -> Result<Option<RetentionAnnouncement>, DbError> {
    sqlx::query(
        "INSERT INTO settings (id, target_worker_version, target_release_repo, \
         allowed_release_domains, updated_at) \
         VALUES (1, '', '', '[]'::jsonb, $1) ON CONFLICT (id) DO NOTHING",
    )
    .bind(now)
    .execute(pool)
    .await?;
    let updated = sqlx::query(
        "UPDATE settings SET task_retention_first_start_at = $1 \
         WHERE id = 1 AND task_retention_first_start_at IS NULL",
    )
    .bind(now)
    .execute(pool)
    .await?;
    if updated.rows_affected() == 0 {
        return Ok(None);
    }
    let announcement = count_announcement(pool, cfg, now).await?;
    tracing::info!(
        output_rows = announcement.output_rows,
        browser_output_rows = announcement.browser_output_rows,
        task_rows = announcement.task_rows,
        "task retention first start: first cleanup in {} hours; {} output rows and {} task rows match the configured windows",
        FIRST_CLEANUP_DELAY_HOURS,
        announcement.output_rows + announcement.browser_output_rows,
        announcement.task_rows
    );
    Ok(Some(announcement))
}

/// Compute `now - days`, returning `None` when the window is disabled or the
/// duration/date subtraction would overflow.
fn cutoff(now: DateTime<Utc>, days: i64) -> Option<DateTime<Utc>> {
    if days <= 0 {
        return None;
    }
    let duration = chrono::Duration::try_days(days)?;
    now.checked_sub_signed(duration)
}

async fn count_announcement(
    pool: &PgPool,
    cfg: RetentionConfig,
    now: DateTime<Utc>,
) -> Result<RetentionAnnouncement, DbError> {
    let mut out = RetentionAnnouncement::default();
    if let Some(cutoff) = cutoff(now, cfg.task_output_days) {
        let (count,): (i64,) = sqlx::query_as(&format!(
            "SELECT count(*) FROM tasks \
             WHERE status IN ({TERMINAL_STATUSES}) AND type <> 'browser'::task_type \
               AND output_deleted = false AND finished_at < $1 \
               AND (stdout IS NOT NULL OR stderr IS NOT NULL)"
        ))
        .bind(cutoff)
        .fetch_one(pool)
        .await?;
        out.output_rows = count;
    }
    if let Some(cutoff) = cutoff(now, cfg.browser_output_days) {
        let (count,): (i64,) = sqlx::query_as(&format!(
            "SELECT count(*) FROM tasks \
             WHERE status IN ({TERMINAL_STATUSES}) AND type = 'browser'::task_type \
               AND output_deleted = false AND finished_at < $1 \
               AND (stdout IS NOT NULL OR stderr IS NOT NULL OR payload ? 'steps')"
        ))
        .bind(cutoff)
        .fetch_one(pool)
        .await?;
        out.browser_output_rows = count;
    }
    if let Some(cutoff) = cutoff(now, cfg.task_days) {
        let (count,): (i64,) = sqlx::query_as(&format!(
            "SELECT count(*) FROM tasks \
             WHERE status IN ({TERMINAL_STATUSES}) AND finished_at < $1"
        ))
        .bind(cutoff)
        .fetch_one(pool)
        .await?;
        out.task_rows = count;
    }
    Ok(out)
}

pub async fn sweep_task_retention_at(
    pool: &PgPool,
    cfg: RetentionConfig,
    now: DateTime<Utc>,
) -> Result<Option<RetentionReport>, DbError> {
    sweep_task_retention_with(pool, cfg, now, RETENTION_MAX_BATCHES_PER_SWEEP).await
}

async fn sweep_task_retention_with(
    pool: &PgPool,
    cfg: RetentionConfig,
    now: DateTime<Utc>,
    max_batches: u32,
) -> Result<Option<RetentionReport>, DbError> {
    sweep_task_retention_bounded(pool, cfg, now, max_batches, RETENTION_BATCH_LIMIT).await
}

async fn sweep_task_retention_bounded(
    pool: &PgPool,
    cfg: RetentionConfig,
    now: DateTime<Utc>,
    max_batches: u32,
    batch_limit: i64,
) -> Result<Option<RetentionReport>, DbError> {
    init_first_start_at(pool, cfg, now).await?;

    type RetentionState = (Option<DateTime<Utc>>, Option<DateTime<Utc>>);
    let state: Option<RetentionState> = sqlx::query_as(
        "SELECT task_retention_first_start_at, task_retention_last_cleanup_at \
         FROM settings WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;
    let Some((Some(first_start), last_cleanup)) = state else {
        return Ok(None);
    };
    if now < first_start + chrono::Duration::hours(FIRST_CLEANUP_DELAY_HOURS) {
        return Ok(None);
    }
    if let Some(last) = last_cleanup {
        if now < last + chrono::Duration::hours(CLEANUP_INTERVAL_HOURS) {
            return Ok(None);
        }
    }

    let mut report = RetentionReport::default();
    let mut capped = false;
    if let Some(cutoff) = cutoff(now, cfg.task_days) {
        let (deleted, hit_cap) = delete_all_batches(pool, cutoff, batch_limit, max_batches).await?;
        report.tasks_deleted = deleted;
        capped |= hit_cap;
    }
    if let Some(cutoff) = cutoff(now, cfg.task_output_days) {
        let (cleared, hit_cap) =
            clear_all_regular_output_batches(pool, cutoff, now, batch_limit, max_batches).await?;
        report.outputs_cleared = cleared;
        capped |= hit_cap;
    }
    if let Some(cutoff) = cutoff(now, cfg.browser_output_days) {
        let (cleared, hit_cap) =
            clear_all_browser_output_batches(pool, cutoff, now, batch_limit, max_batches).await?;
        report.browser_outputs_cleared = cleared;
        capped |= hit_cap;
    }

    if !report.is_empty() {
        let mut entry = AuditNew::new(ActorType::System, "sweeper", "task_cleanup");
        entry.detail = serde_json::json!({
            "outputs_cleared": report.outputs_cleared,
            "browser_outputs_cleared": report.browser_outputs_cleared,
            "tasks_deleted": report.tasks_deleted,
        });
        if let Err(e) = crate::models::audit::append_chained(pool, entry).await {
            tracing::warn!("task retention audit append failed: {e}");
        }
        tracing::info!(
            outputs_cleared = report.outputs_cleared,
            browser_outputs_cleared = report.browser_outputs_cleared,
            tasks_deleted = report.tasks_deleted,
            "task retention cleanup completed"
        );
    }

    if !capped {
        sqlx::query("UPDATE settings SET task_retention_last_cleanup_at = $1 WHERE id = 1")
            .bind(now)
            .execute(pool)
            .await?;
    }
    Ok(Some(report))
}

pub async fn sweep_task_retention(
    pool: &PgPool,
    cfg: RetentionConfig,
) -> Result<Option<RetentionReport>, DbError> {
    sweep_task_retention_at(pool, cfg, Utc::now()).await
}

fn delete_batch_sql() -> String {
    format!(
        "WITH batch AS ( \
           SELECT id FROM tasks \
           WHERE status IN ({TERMINAL_STATUSES}) AND finished_at < $1 \
           ORDER BY finished_at \
           LIMIT $2 \
           FOR UPDATE SKIP LOCKED \
         ) \
         DELETE FROM tasks AS t USING batch AS b WHERE t.id = b.id RETURNING t.id"
    )
}

fn clear_regular_output_batch_sql() -> String {
    format!(
        "WITH batch AS ( \
           SELECT id FROM tasks \
           WHERE status IN ({TERMINAL_STATUSES}) AND type <> 'browser'::task_type \
             AND output_deleted = false AND finished_at < $1 \
             AND (stdout IS NOT NULL OR stderr IS NOT NULL) \
           ORDER BY finished_at \
           LIMIT $2 \
           FOR UPDATE SKIP LOCKED \
         ) \
         UPDATE tasks AS t \
         SET stdout = NULL, stderr = NULL, output_deleted = true, updated_at = $3 \
         FROM batch AS b WHERE t.id = b.id RETURNING t.id"
    )
}

fn clear_browser_output_batch_sql() -> String {
    format!(
        "WITH batch AS ( \
           SELECT id FROM tasks \
           WHERE status IN ({TERMINAL_STATUSES}) AND type = 'browser'::task_type \
             AND output_deleted = false AND finished_at < $1 \
             AND (stdout IS NOT NULL OR stderr IS NOT NULL OR payload ? 'steps') \
           ORDER BY finished_at \
           LIMIT $2 \
           FOR UPDATE SKIP LOCKED \
         ) \
         UPDATE tasks AS t \
         SET stdout = NULL, stderr = NULL, payload = t.payload - 'steps', \
             output_deleted = true, updated_at = $3 \
         FROM batch AS b WHERE t.id = b.id RETURNING t.id"
    )
}

async fn delete_task_batch(
    pool: &PgPool,
    cutoff: DateTime<Utc>,
    batch_limit: i64,
) -> Result<u64, DbError> {
    let mut tx = pool.begin().await?;
    let ids: Vec<(uuid::Uuid,)> = sqlx::query_as(&delete_batch_sql())
        .bind(cutoff)
        .bind(batch_limit)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ids.len() as u64)
}

async fn clear_regular_output_batch(
    pool: &PgPool,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
    batch_limit: i64,
) -> Result<u64, DbError> {
    let mut tx = pool.begin().await?;
    let ids: Vec<(uuid::Uuid,)> = sqlx::query_as(&clear_regular_output_batch_sql())
        .bind(cutoff)
        .bind(batch_limit)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ids.len() as u64)
}

async fn clear_browser_output_batch(
    pool: &PgPool,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
    batch_limit: i64,
) -> Result<u64, DbError> {
    let mut tx = pool.begin().await?;
    let ids: Vec<(uuid::Uuid,)> = sqlx::query_as(&clear_browser_output_batch_sql())
        .bind(cutoff)
        .bind(batch_limit)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ids.len() as u64)
}

async fn delete_all_batches(
    pool: &PgPool,
    cutoff: DateTime<Utc>,
    batch_limit: i64,
    max_batches: u32,
) -> Result<(u64, bool), DbError> {
    let mut total = 0;
    for batch_index in 0..max_batches {
        let n = delete_task_batch(pool, cutoff, batch_limit).await?;
        total += n;
        if n < batch_limit as u64 {
            return Ok((total, false));
        }
        if batch_index + 1 == max_batches {
            return Ok((total, true));
        }
    }
    Ok((total, false))
}

async fn clear_all_regular_output_batches(
    pool: &PgPool,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
    batch_limit: i64,
    max_batches: u32,
) -> Result<(u64, bool), DbError> {
    let mut total = 0;
    for batch_index in 0..max_batches {
        let n = clear_regular_output_batch(pool, cutoff, now, batch_limit).await?;
        total += n;
        if n < batch_limit as u64 {
            return Ok((total, false));
        }
        if batch_index + 1 == max_batches {
            return Ok((total, true));
        }
    }
    Ok((total, false))
}

async fn clear_all_browser_output_batches(
    pool: &PgPool,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
    batch_limit: i64,
    max_batches: u32,
) -> Result<(u64, bool), DbError> {
    let mut total = 0;
    for batch_index in 0..max_batches {
        let n = clear_browser_output_batch(pool, cutoff, now, batch_limit).await?;
        total += n;
        if n < batch_limit as u64 {
            return Ok((total, false));
        }
        if batch_index + 1 == max_batches {
            return Ok((total, true));
        }
    }
    Ok((total, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::enums::{TaskStatus, TaskType};
    use uuid::Uuid;

    async fn fresh_pool() -> Option<(PgPool, tokio::sync::MutexGuard<'static, ()>)> {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return None;
        };
        let guard = crate::db::LIVE_DB_GUARD.lock().await;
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
        Some((pool, guard))
    }

    async fn insert_task(
        pool: &PgPool,
        task_type: TaskType,
        status: TaskStatus,
        finished_at: Option<DateTime<Utc>>,
        stdout: Option<&str>,
        stderr: Option<&str>,
        payload: serde_json::Value,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO tasks (id, vm_id, type, payload, status, stdout, stderr, retries, \
             created_by, finished_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0, 'test', $8, $9, $9)",
        )
        .bind(id)
        .bind(Uuid::new_v4())
        .bind(task_type)
        .bind(payload)
        .bind(status)
        .bind(stdout)
        .bind(stderr)
        .bind(finished_at)
        .bind(now)
        .execute(pool)
        .await
        .expect("insert task");
        id
    }

    fn config() -> RetentionConfig {
        RetentionConfig {
            task_output_days: 30,
            task_days: 365,
            browser_output_days: 7,
        }
    }

    async fn task_row(
        pool: &PgPool,
        id: Uuid,
    ) -> Option<(Option<String>, Option<String>, bool, serde_json::Value)> {
        sqlx::query_as("SELECT stdout, stderr, output_deleted, payload FROM tasks WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .unwrap()
    }

    async fn cleanup_audits(pool: &PgPool) -> Vec<serde_json::Value> {
        sqlx::query_scalar(
            "SELECT detail FROM audit_log WHERE event_type = 'task_cleanup' ORDER BY id ASC",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn last_cleanup_at(pool: &PgPool) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT task_retention_last_cleanup_at FROM settings WHERE id = 1")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[test]
    fn cutoff_rejects_overflowing_days_without_panicking() {
        let now = Utc::now();
        assert!(cutoff(now, i64::MAX).is_none());
        assert!(cutoff(now, 30).is_some());
        assert_eq!(
            cutoff(now, 30),
            now.checked_sub_signed(chrono::Duration::days(30))
        );
    }

    #[tokio::test]
    async fn task_output_is_cleared_after_retention() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = config();
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let old = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(31)),
            Some("secret output"),
            Some("secret error"),
            serde_json::json!({"command": "id", "timeout": 60}),
        )
        .await;
        let recent = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(29)),
            Some("still here"),
            None,
            serde_json::json!({"command": "id", "timeout": 60}),
        )
        .await;

        let report = sweep_task_retention_at(&pool, cfg, now)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert_eq!(report.outputs_cleared, 1);

        let (old_stdout, old_stderr, old_marker, _) = task_row(&pool, old).await.unwrap();
        let (recent_stdout, _, recent_marker, _) = task_row(&pool, recent).await.unwrap();
        assert!(
            old_stdout.is_none(),
            "old stdout must be wiped: {old_stdout:?}"
        );
        assert!(
            old_stderr.is_none(),
            "old stderr must be wiped: {old_stderr:?}"
        );
        assert!(
            old_marker,
            "the wiped task carries the output_deleted marker"
        );
        assert_eq!(recent_stdout.as_deref(), Some("still here"));
        assert!(!recent_marker);
    }

    #[tokio::test]
    async fn browser_output_and_steps_use_their_own_window() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = config();
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let steps = serde_json::json!([{"action": "type", "selector": "#pw", "text": "hunter2"}]);
        let old = insert_task(
            &pool,
            TaskType::Browser,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(8)),
            Some("step 1 (screenshot): data:image/jpeg;base64,AAAA"),
            Some("stderr capture"),
            serde_json::json!({"steps": steps, "timeout": 60}),
        )
        .await;
        let recent = insert_task(
            &pool,
            TaskType::Browser,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(6)),
            Some("step 1 (get_text): hello"),
            None,
            serde_json::json!({"steps": steps, "timeout": 60}),
        )
        .await;

        let report = sweep_task_retention_at(&pool, cfg, now)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert_eq!(report.browser_outputs_cleared, 1);
        assert_eq!(report.outputs_cleared, 0);

        let (stdout, stderr, marker, payload) = task_row(&pool, old).await.unwrap();
        assert!(stdout.is_none());
        assert!(stderr.is_none());
        assert!(marker);
        assert!(
            payload.get("steps").is_none(),
            "browser steps must be wiped: {payload}"
        );
        assert_eq!(payload["timeout"], 60);
        let (stdout, _, marker, payload) = task_row(&pool, recent).await.unwrap();
        assert!(stdout.is_some());
        assert!(!marker);
        assert_eq!(payload["steps"], steps);
    }

    #[tokio::test]
    async fn finished_task_rows_are_deleted_after_their_window() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = RetentionConfig {
            task_output_days: 0,
            task_days: 365,
            browser_output_days: 0,
        };
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let old = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(366)),
            Some("old"),
            None,
            serde_json::json!({}),
        )
        .await;
        let recent = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(364)),
            Some("recent"),
            None,
            serde_json::json!({}),
        )
        .await;

        let report = sweep_task_retention_at(&pool, cfg, now)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert_eq!(report.tasks_deleted, 1);
        assert!(task_row(&pool, old).await.is_none(), "old task row deleted");
        assert!(task_row(&pool, recent).await.is_some(), "recent task kept");
    }

    #[tokio::test]
    async fn zero_disables_each_retention_window() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let zero = RetentionConfig {
            task_output_days: 0,
            task_days: 0,
            browser_output_days: 0,
        };
        init_first_start_at(&pool, zero, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let regular = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(400)),
            Some("keep"),
            Some("keep"),
            serde_json::json!({}),
        )
        .await;
        let browser = insert_task(
            &pool,
            TaskType::Browser,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(400)),
            Some("keep"),
            None,
            serde_json::json!({"steps": [{"action": "get_text"}], "timeout": 60}),
        )
        .await;

        let report = sweep_task_retention_at(&pool, zero, now)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert!(report.is_empty());
        for id in [regular, browser] {
            let (stdout, _, marker, _) = task_row(&pool, id).await.unwrap();
            assert_eq!(stdout.as_deref(), Some("keep"));
            assert!(!marker);
        }
        assert!(cleanup_audits(&pool).await.is_empty());
    }

    #[tokio::test]
    async fn each_window_can_be_disabled_independently() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = RetentionConfig {
            task_output_days: 0,
            task_days: 0,
            browser_output_days: 7,
        };
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let regular = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(100)),
            Some("keep"),
            None,
            serde_json::json!({}),
        )
        .await;
        let browser = insert_task(
            &pool,
            TaskType::Browser,
            TaskStatus::Succeeded,
            Some(now - chrono::Duration::days(8)),
            Some("wipe"),
            None,
            serde_json::json!({"steps": [{"action": "get_text"}], "timeout": 60}),
        )
        .await;
        let report = sweep_task_retention_at(&pool, cfg, now)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert_eq!(report.outputs_cleared, 0);
        assert_eq!(report.browser_outputs_cleared, 1);
        assert_eq!(
            task_row(&pool, regular).await.unwrap().0.as_deref(),
            Some("keep")
        );
        assert!(task_row(&pool, browser).await.unwrap().0.is_none());
    }

    #[tokio::test]
    async fn unfinished_tasks_are_never_touched() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = RetentionConfig {
            task_output_days: 1,
            task_days: 1,
            browser_output_days: 1,
        };
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let old = now - chrono::Duration::days(100);
        let mut ids = Vec::new();
        for (task_type, status, payload) in [
            (
                TaskType::Command,
                TaskStatus::Pending,
                serde_json::json!({}),
            ),
            (
                TaskType::Command,
                TaskStatus::Dispatched,
                serde_json::json!({}),
            ),
            (
                TaskType::Command,
                TaskStatus::Running,
                serde_json::json!({}),
            ),
            (
                TaskType::Browser,
                TaskStatus::Running,
                serde_json::json!({"steps": [{"action": "get_text"}], "timeout": 60}),
            ),
        ] {
            ids.push(
                insert_task(
                    &pool,
                    task_type,
                    status,
                    Some(old),
                    Some("running output"),
                    Some("running error"),
                    payload,
                )
                .await,
            );
        }

        let report = sweep_task_retention_at(&pool, cfg, now)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert!(report.is_empty());
        for id in ids {
            let (stdout, stderr, marker, _) = task_row(&pool, id).await.unwrap();
            assert_eq!(stdout.as_deref(), Some("running output"));
            assert_eq!(stderr.as_deref(), Some("running error"));
            assert!(!marker);
        }
    }

    #[tokio::test]
    async fn cleanup_works_in_batches_of_at_most_500() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = config();
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let old = now - chrono::Duration::days(31);
        sqlx::query(
            "INSERT INTO tasks (id, vm_id, type, payload, status, stdout, retries, created_by, \
             finished_at, created_at, updated_at) \
             SELECT gen_random_uuid(), gen_random_uuid(), 'command'::task_type, '{}'::jsonb, \
                    'succeeded'::task_status, 'batch output', 0, 'test', $1, $1, $1 \
             FROM generate_series(1, 1201)",
        )
        .bind(old)
        .execute(&pool)
        .await
        .unwrap();

        let cutoff = now - chrono::Duration::days(30);
        assert_eq!(
            clear_regular_output_batch(&pool, cutoff, now, RETENTION_BATCH_LIMIT)
                .await
                .unwrap(),
            500
        );
        assert_eq!(
            clear_regular_output_batch(&pool, cutoff, now, RETENTION_BATCH_LIMIT)
                .await
                .unwrap(),
            500
        );
        assert_eq!(
            clear_regular_output_batch(&pool, cutoff, now, RETENTION_BATCH_LIMIT)
                .await
                .unwrap(),
            201
        );
        assert_eq!(
            clear_regular_output_batch(&pool, cutoff, now, RETENTION_BATCH_LIMIT)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn first_cleanup_waits_24_hours_announces_and_audits() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let t0 = Utc::now();
        let cfg = config();
        let old = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(t0 - chrono::Duration::days(31)),
            Some("old output"),
            None,
            serde_json::json!({}),
        )
        .await;
        let delete_old = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Failed,
            Some(t0 - chrono::Duration::days(366)),
            None,
            None,
            serde_json::json!({}),
        )
        .await;

        let announcement = init_first_start_at(&pool, cfg, t0)
            .await
            .unwrap()
            .expect("first start announced");
        assert_eq!(announcement.output_rows, 1);
        assert_eq!(announcement.task_rows, 1);
        assert!(
            init_first_start_at(&pool, cfg, t0 + chrono::Duration::minutes(5))
                .await
                .unwrap()
                .is_none(),
            "the first-start state is recorded once"
        );

        // Before 24 hours nothing is touched and no cleanup audit is written.
        assert!(
            sweep_task_retention_at(&pool, cfg, t0 + chrono::Duration::hours(23))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            task_row(&pool, old).await.unwrap().0.as_deref(),
            Some("old output")
        );
        assert!(task_row(&pool, delete_old).await.is_some());
        assert!(cleanup_audits(&pool).await.is_empty());

        // After 24 hours the cleanup runs and writes one audit entry with counts only.
        let report = sweep_task_retention_at(
            &pool,
            cfg,
            t0 + chrono::Duration::hours(24) + chrono::Duration::seconds(1),
        )
        .await
        .unwrap()
        .expect("cleanup ran after 24 hours");
        assert_eq!(report.outputs_cleared, 1);
        assert_eq!(report.tasks_deleted, 1);
        assert!(task_row(&pool, old).await.unwrap().0.is_none());
        assert!(task_row(&pool, delete_old).await.is_none());

        let audits = cleanup_audits(&pool).await;
        assert_eq!(audits.len(), 1);
        let detail = audits[0].as_object().unwrap();
        assert!(!detail.is_empty());
        assert!(
            detail.values().all(serde_json::Value::is_number),
            "{detail:?}"
        );
        assert_eq!(detail["outputs_cleared"], 1);
        assert_eq!(detail["browser_outputs_cleared"], 0);
        assert_eq!(detail["tasks_deleted"], 1);

        let report = crate::models::audit::verify_chain_report(&pool)
            .await
            .unwrap();
        assert!(report.intact, "audit chain stays intact: {report:?}");
    }

    #[tokio::test]
    async fn cleanup_runs_hourly_and_audits_only_non_empty_runs() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let t0 = Utc::now();
        let cfg = config();
        init_first_start_at(&pool, cfg, t0 - chrono::Duration::days(2))
            .await
            .unwrap();
        let first = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(t0 - chrono::Duration::days(31)),
            Some("first"),
            None,
            serde_json::json!({}),
        )
        .await;

        let report = sweep_task_retention_at(&pool, cfg, t0)
            .await
            .unwrap()
            .expect("first hourly run");
        assert_eq!(report.outputs_cleared, 1);
        assert_eq!(cleanup_audits(&pool).await.len(), 1);

        // Less than an hour later: skipped.
        let second = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(t0 - chrono::Duration::days(31)),
            Some("second"),
            None,
            serde_json::json!({}),
        )
        .await;
        assert!(
            sweep_task_retention_at(&pool, cfg, t0 + chrono::Duration::minutes(30))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            task_row(&pool, second).await.unwrap().0.as_deref(),
            Some("second")
        );
        assert_eq!(cleanup_audits(&pool).await.len(), 1);

        // An hour later: runs again and appends one more audit row.
        let report = sweep_task_retention_at(&pool, cfg, t0 + chrono::Duration::hours(1))
            .await
            .unwrap()
            .expect("second hourly run");
        assert_eq!(report.outputs_cleared, 1);
        assert_eq!(cleanup_audits(&pool).await.len(), 2);
        assert!(task_row(&pool, first).await.unwrap().0.is_none());
        assert!(task_row(&pool, second).await.unwrap().0.is_none());

        // Empty run: still advances the hourly clock, writes no audit row.
        assert!(
            sweep_task_retention_at(&pool, cfg, t0 + chrono::Duration::hours(2))
                .await
                .unwrap()
                .expect("third hourly run")
                .is_empty()
        );
        assert_eq!(cleanup_audits(&pool).await.len(), 2);
    }

    #[tokio::test]
    async fn cleanup_audit_never_deletes_audit_rows() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let t0 = Utc::now();
        let cfg = config();
        init_first_start_at(&pool, cfg, t0 - chrono::Duration::days(2))
            .await
            .unwrap();
        // An audit row older than every retention window.
        let mut entry = AuditNew::new(ActorType::System, "test", "old_audit");
        entry.detail = serde_json::json!({"note": "keep"});
        let old_audit = crate::models::audit::append_chained(&pool, entry)
            .await
            .unwrap();
        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("UPDATE audit_log SET ts = now() - interval '500 days' WHERE id = $1")
            .bind(old_audit.id)
            .execute(&pool)
            .await
            .unwrap();
        let old_task = insert_task(
            &pool,
            TaskType::Command,
            TaskStatus::Succeeded,
            Some(t0 - chrono::Duration::days(400)),
            Some("old"),
            None,
            serde_json::json!({}),
        )
        .await;

        sweep_task_retention_at(&pool, cfg, t0)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert!(task_row(&pool, old_task).await.is_none());
        let (old_still_there,): (bool,) =
            sqlx::query_as("SELECT EXISTS (SELECT 1 FROM audit_log WHERE id = $1)")
                .bind(old_audit.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(old_still_there, "audit rows are never deleted by retention");
    }

    #[tokio::test]
    async fn cleanup_selection_uses_the_partial_indexes() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL enable_seqscan = off")
            .execute(&mut *tx)
            .await
            .unwrap();
        let now = Utc::now();
        let delete_plan: Vec<(String,)> =
            sqlx::query_as(&format!("EXPLAIN (FORMAT TEXT) {}", delete_batch_sql()))
                .bind(now)
                .bind(RETENTION_BATCH_LIMIT)
                .fetch_all(&mut *tx)
                .await
                .unwrap();
        let regular_plan: Vec<(String,)> = sqlx::query_as(&format!(
            "EXPLAIN (FORMAT TEXT) {}",
            clear_regular_output_batch_sql()
        ))
        .bind(now)
        .bind(RETENTION_BATCH_LIMIT)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let browser_plan: Vec<(String,)> = sqlx::query_as(&format!(
            "EXPLAIN (FORMAT TEXT) {}",
            clear_browser_output_batch_sql()
        ))
        .bind(now)
        .bind(RETENTION_BATCH_LIMIT)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let dump = |label: &str, plan: &[(String,)]| {
            let text = plan
                .iter()
                .map(|(line,)| line.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            println!("{label} plan:\n{text}");
            text
        };
        let delete_text = dump("task delete", &delete_plan);
        let regular_text = dump("regular output", &regular_plan);
        let browser_text = dump("browser output", &browser_plan);
        assert!(
            delete_text.contains("ix_tasks_terminal_finished_at"),
            "{delete_text}"
        );
        assert!(
            regular_text.contains("ix_tasks_output_pending_finished_at"),
            "{regular_text}"
        );
        assert!(
            browser_text.contains("ix_tasks_output_pending_finished_at"),
            "{browser_text}"
        );
    }

    #[tokio::test]
    async fn capped_regular_output_sweep_stops_at_max_batches_and_retries() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = RetentionConfig {
            task_output_days: 30,
            task_days: 0,
            browser_output_days: 0,
        };
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let old = now - chrono::Duration::days(31);
        sqlx::query(
            "INSERT INTO tasks (id, vm_id, type, payload, status, stdout, retries, created_by, \
             finished_at, created_at, updated_at) \
             SELECT gen_random_uuid(), gen_random_uuid(), 'command'::task_type, '{}'::jsonb, \
                    'succeeded'::task_status, 'batch output', 0, 'test', $1, $1, $1 \
             FROM generate_series(1, 5)",
        )
        .bind(old)
        .execute(&pool)
        .await
        .unwrap();

        let first = sweep_task_retention_bounded(&pool, cfg, now, 1, 2)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert_eq!(first.outputs_cleared, 2);
        let (cleared,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tasks WHERE output_deleted = true")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(cleared, 2, "a capped sweep clears exactly one batch");
        assert!(
            last_cleanup_at(&pool).await.is_none(),
            "a capped sweep must not advance the hourly clock"
        );
        let audits = cleanup_audits(&pool).await;
        assert_eq!(audits.len(), 1, "a capped run still writes its audit row");
        assert_eq!(audits[0]["outputs_cleared"], 2);

        let second = sweep_task_retention_bounded(&pool, cfg, now, 1, 2)
            .await
            .unwrap()
            .expect("a second sweep runs immediately");
        assert_eq!(second.outputs_cleared, 2);
        assert!(last_cleanup_at(&pool).await.is_none());
        assert_eq!(cleanup_audits(&pool).await.len(), 2);

        let third = sweep_task_retention_bounded(&pool, cfg, now, 1, 2)
            .await
            .unwrap()
            .expect("the final sweep runs immediately");
        assert_eq!(third.outputs_cleared, 1);
        assert_eq!(
            last_cleanup_at(&pool).await.map(|t| t.timestamp()),
            Some(now.timestamp())
        );
        let (remaining,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tasks WHERE stdout IS NOT NULL")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
    }

    #[tokio::test]
    async fn capped_delete_and_browser_sweeps_stop_and_resume() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let cfg = RetentionConfig {
            task_output_days: 0,
            task_days: 365,
            browser_output_days: 7,
        };
        init_first_start_at(&pool, cfg, now - chrono::Duration::days(2))
            .await
            .unwrap();
        let old_delete = now - chrono::Duration::days(400);
        let old_browser = now - chrono::Duration::days(8);
        sqlx::query(
            "INSERT INTO tasks (id, vm_id, type, payload, status, retries, created_by, \
             finished_at, created_at, updated_at) \
             SELECT gen_random_uuid(), gen_random_uuid(), 'command'::task_type, '{}'::jsonb, \
                    'succeeded'::task_status, 0, 'test', $1, $1, $1 \
             FROM generate_series(1, 3)",
        )
        .bind(old_delete)
        .execute(&pool)
        .await
        .unwrap();
        for _ in 0..3 {
            insert_task(
                &pool,
                TaskType::Browser,
                TaskStatus::Succeeded,
                Some(old_browser),
                Some("capture"),
                None,
                serde_json::json!({"steps": [{"action": "get_text"}], "timeout": 60}),
            )
            .await;
        }

        let first = sweep_task_retention_bounded(&pool, cfg, now, 1, 2)
            .await
            .unwrap()
            .expect("cleanup ran");
        assert_eq!(first.tasks_deleted, 2);
        assert_eq!(first.browser_outputs_cleared, 2);
        let (tasks_left,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tasks_left, 4);
        let (browser_cleared,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM tasks \
             WHERE type = 'browser'::task_type AND output_deleted = true",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            browser_cleared, 2,
            "only one browser output batch is cleared"
        );
        assert!(last_cleanup_at(&pool).await.is_none());
        assert_eq!(cleanup_audits(&pool).await.len(), 1);

        let second = sweep_task_retention_bounded(&pool, cfg, now, 1, 2)
            .await
            .unwrap()
            .expect("a second sweep runs immediately");
        assert_eq!(second.tasks_deleted, 1);
        assert_eq!(second.browser_outputs_cleared, 1);
        assert_eq!(
            last_cleanup_at(&pool).await.map(|t| t.timestamp()),
            Some(now.timestamp())
        );
        assert_eq!(cleanup_audits(&pool).await.len(), 2);
    }

    #[tokio::test]
    async fn output_pending_index_excludes_rows_without_output() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let indexdef: String = sqlx::query_scalar(
            "SELECT indexdef FROM pg_indexes \
             WHERE schemaname = 'public' AND tablename = 'tasks' \
               AND indexname = 'ix_tasks_output_pending_finished_at'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(indexdef.contains("stdout IS NOT NULL"), "{indexdef}");
        assert!(indexdef.contains("stderr IS NOT NULL"), "{indexdef}");
        assert!(indexdef.contains("payload ? 'steps'"), "{indexdef}");
    }
}
