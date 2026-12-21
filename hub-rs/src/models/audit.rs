//! `audit_log` — append-only, tamper-evident audit trail.
//!
//! Each row stores `row_hash = H(prev_hash || canonical(fields))`, forming a
//! hash chain; rows are only ever inserted. Version 1 rows commit to the
//! original field map; version 2 rows also commit to `ts` and `hash_version`.
//! `audit_chain_head` stores the expected row count, last id and last hash in
//! the same transaction as each append so truncation is detectable.

use chrono::{DateTime, SecondsFormat, Timelike, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::db::DbError;

use super::enums::ActorType;

const COLUMNS: &str = "id, ts, actor_type, actor_id, event_type, vm_id, action_name, command, \
                      result_status, exit_code, detail, source_ip, prev_hash, row_hash, \
                      hash_version";

/// Legacy rows (before migration 0013) use the original field map.
pub const HASH_VERSION_LEGACY: i16 = 1;
/// New rows also commit to `ts` and `hash_version`.
pub const HASH_VERSION_CHAINED: i16 = 2;
const VERIFY_BATCH: i64 = 1000;

/// Chain root: 64 zeros (parity with `app.core.audit.GENESIS_HASH`).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// PostgreSQL transaction-level advisory-lock key that serializes audit
/// appends ("HUGINA", parity with `app.core.audit._AUDIT_LOCK_KEY`).
pub const AUDIT_LOCK_KEY: i64 = 0x4855_4749_4E41;

/// One immutable audit row.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct AuditLog {
    pub id: i64,
    pub ts: DateTime<Utc>,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub event_type: String,
    pub vm_id: Option<Uuid>,
    pub action_name: Option<String>,
    pub command: Option<String>,
    pub result_status: Option<String>,
    pub exit_code: Option<i32>,
    pub detail: serde_json::Value,
    pub source_ip: Option<String>,
    pub prev_hash: String,
    pub row_hash: String,
    pub hash_version: i16,
}

/// A new audit entry *before* hashing: exactly the fields `record()` commits
/// to. The security module turns this into `(prev_hash, row_hash)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditNew {
    pub actor_type: ActorType,
    pub actor_id: String,
    pub event_type: String,
    pub vm_id: Option<Uuid>,
    pub action_name: Option<String>,
    pub command: Option<String>,
    pub result_status: Option<String>,
    pub exit_code: Option<i32>,
    pub detail: serde_json::Value,
    pub source_ip: Option<String>,
}

impl AuditNew {
    pub fn new(
        actor_type: ActorType,
        actor_id: impl Into<String>,
        event_type: impl Into<String>,
    ) -> Self {
        Self {
            actor_type,
            actor_id: actor_id.into(),
            event_type: event_type.into(),
            vm_id: None,
            action_name: None,
            command: None,
            result_status: None,
            exit_code: None,
            detail: serde_json::Value::Object(serde_json::Map::new()),
            source_ip: None,
        }
    }

    /// The exact dict the Python writer hashes (canonical JSON, sorted keys).
    /// Provided so the security module's hashing has a single source of truth
    /// for field inclusion and `vm_id` stringification.
    pub fn hash_fields(&self) -> serde_json::Value {
        serde_json::json!({
            "actor_type": self.actor_type.as_str(),
            "actor_id": self.actor_id,
            "event_type": self.event_type,
            "vm_id": self.vm_id.map(|id| id.to_string()),
            "action_name": self.action_name,
            "command": self.command,
            "result_status": self.result_status,
            "exit_code": self.exit_code,
            "detail": self.detail,
            "source_ip": self.source_ip,
        })
    }

    /// Field map for the row's hash version. Version 1 is the original map
    /// (byte-for-byte the Python writer's dict); version 2 adds `ts` and
    /// `hash_version`.
    pub fn hash_fields_versioned(&self, ts: DateTime<Utc>, hash_version: i16) -> serde_json::Value {
        let mut fields = self.hash_fields();
        if hash_version == HASH_VERSION_CHAINED {
            if let Some(map) = fields.as_object_mut() {
                map.insert("ts".into(), serde_json::Value::String(format_ts(ts)));
                map.insert(
                    "hash_version".into(),
                    serde_json::Value::from(HASH_VERSION_CHAINED),
                );
            }
        }
        fields
    }
}

impl AuditLog {
    /// The exact dict this persisted row commits to, selected by its version.
    pub fn hash_fields(&self) -> serde_json::Value {
        AuditNew {
            actor_type: self.actor_type,
            actor_id: self.actor_id.clone(),
            event_type: self.event_type.clone(),
            vm_id: self.vm_id,
            action_name: self.action_name.clone(),
            command: self.command.clone(),
            result_status: self.result_status.clone(),
            exit_code: self.exit_code,
            detail: self.detail.clone(),
            source_ip: self.source_ip.clone(),
        }
        .hash_fields_versioned(self.ts, self.hash_version)
    }
}

/// RFC 3339 UTC with exactly six fractional digits, as stored and hashed.
fn format_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn truncate_to_micros(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_nanosecond((ts.nanosecond() / 1_000) * 1_000)
        .expect("microsecond truncation is valid")
}

/// Hash chain head (`last_hash` of the newest row, or GENESIS when empty).
#[cfg(test)]
pub async fn chain_head(pool: &PgPool) -> Result<String, DbError> {
    let head: Option<(String,)> =
        sqlx::query_as("SELECT last_hash FROM audit_chain_head WHERE id = 1")
            .fetch_optional(pool)
            .await?;
    Ok(head
        .map(|(h,)| h)
        .unwrap_or_else(|| GENESIS_HASH.to_string()))
}

/// Append one entry, computing the hash chain link while holding the
/// transaction-level advisory lock (so concurrent appends serialize exactly
/// like `app.core.audit.record`). The entry timestamp and the chain head are
/// committed in the same transaction as the row.
pub async fn append_chained(pool: &PgPool, new: AuditNew) -> Result<AuditLog, DbError> {
    let mut tx = pool.begin().await?;
    let row = append_chained_on(&mut tx, new).await?;
    tx.commit().await?;
    crate::services::audit_anchor::notify_if_sensitive(&row.event_type);
    Ok(row)
}

/// Append one entry inside an existing transaction (or savepoint). The caller
/// owns the commit and the post-commit notification. The advisory lock is
/// taken here, so call this after every other row lock (VM, task, user or
/// token) to keep one lock order.
pub async fn append_chained_on(
    conn: &mut sqlx::PgConnection,
    mut new: AuditNew,
) -> Result<AuditLog, DbError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUDIT_LOCK_KEY)
        .execute(&mut *conn)
        .await?;
    let ts = truncate_to_micros(Utc::now());

    // Hash the detail exactly as PostgreSQL JSONB will return it.
    let detail: serde_json::Value = sqlx::query_scalar("SELECT ($1::text)::jsonb")
        .bind(new.detail.to_string())
        .fetch_one(&mut *conn)
        .await?;
    new.detail = detail;

    let head: Option<(String,)> =
        sqlx::query_as("SELECT last_hash FROM audit_chain_head WHERE id = 1")
            .fetch_optional(&mut *conn)
            .await?;
    let head = match head {
        Some((hash,)) => hash,
        None => {
            let last: Option<(String,)> =
                sqlx::query_as("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1")
                    .fetch_optional(&mut *conn)
                    .await?;
            tracing::error!(
                "audit_chain_head row is missing; chaining new audit entries to the last \
                 audit_log row without recreating the head"
            );
            last.map(|(hash,)| hash)
                .unwrap_or_else(|| GENESIS_HASH.to_owned())
        }
    };
    let fields = new.hash_fields_versioned(ts, HASH_VERSION_CHAINED);
    let row_hash = crate::security::audit::compute_row_hash(&head, &fields);

    let row = sqlx::query_as::<_, AuditLog>(&format!(
        "INSERT INTO audit_log (id, ts, actor_type, actor_id, event_type, vm_id, action_name, \
         command, result_status, exit_code, detail, source_ip, prev_hash, row_hash, \
         hash_version) \
         VALUES (DEFAULT, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
         RETURNING {COLUMNS}"
    ))
    .bind(ts)
    .bind(new.actor_type)
    .bind(&new.actor_id)
    .bind(&new.event_type)
    .bind(new.vm_id)
    .bind(&new.action_name)
    .bind(&new.command)
    .bind(&new.result_status)
    .bind(new.exit_code)
    .bind(&new.detail)
    .bind(&new.source_ip)
    .bind(&head)
    .bind(&row_hash)
    .bind(HASH_VERSION_CHAINED)
    .fetch_one(&mut *conn)
    .await?;

    sqlx::query(
        "UPDATE audit_chain_head \
         SET row_count = row_count + 1, last_id = $1, last_hash = $2, updated_at = $3 \
         WHERE id = 1",
    )
    .bind(row.id)
    .bind(&row_hash)
    .bind(ts)
    .execute(&mut *conn)
    .await?;

    Ok(row)
}

/// Result of verifying the persisted audit chain.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub intact: bool,
    pub rows: i64,
    pub legacy_rows: i64,
    pub head_hash: String,
    pub last_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_id: Option<i64>,
}

/// Verify the whole persisted chain in batches from a single REPEATABLE READ
/// snapshot so a concurrent append can never cause a false alarm.
pub async fn verify_chain_report(pool: &PgPool) -> Result<VerifyReport, DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;

    let head: Option<(i64, i64, String, i64)> = sqlx::query_as(
        "SELECT row_count, last_id, last_hash, legacy_last_id \
         FROM audit_chain_head WHERE id = 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some((head_row_count, head_last_id, head_last_hash, legacy_last_id)) = head else {
        tx.commit().await?;
        return Ok(VerifyReport {
            intact: false,
            rows: 0,
            legacy_rows: 0,
            head_hash: GENESIS_HASH.to_owned(),
            last_id: 0,
            reason: Some("head_mismatch".to_owned()),
            at_id: Some(0),
        });
    };

    let mut prev_hash = GENESIS_HASH.to_owned();
    let mut rows = 0i64;
    let mut legacy_rows = 0i64;
    let mut last_id = 0i64;
    let mut last_hash = GENESIS_HASH.to_owned();
    let mut cursor = 0i64;
    let mut failure: Option<(&'static str, i64)> = None;

    loop {
        let batch = sqlx::query_as::<_, AuditLog>(&format!(
            "SELECT {COLUMNS} FROM audit_log \
             WHERE id > $1 ORDER BY id ASC LIMIT $2"
        ))
        .bind(cursor)
        .bind(VERIFY_BATCH)
        .fetch_all(&mut *tx)
        .await?;
        if batch.is_empty() {
            break;
        }
        let batch_len = batch.len();
        for row in &batch {
            rows += 1;
            if row.hash_version == HASH_VERSION_LEGACY {
                legacy_rows += 1;
            }
            let version_ok = match row.hash_version {
                HASH_VERSION_LEGACY => row.id <= legacy_last_id,
                HASH_VERSION_CHAINED => row.id > legacy_last_id,
                _ => false,
            };
            if !version_ok {
                failure = Some(("bad_version", row.id));
                break;
            }
            let expected = crate::security::audit::compute_row_hash(&prev_hash, &row.hash_fields());
            if row.prev_hash != prev_hash || row.row_hash != expected {
                failure = Some(("broken_link", row.id));
                break;
            }
            prev_hash = row.row_hash.clone();
            last_id = row.id;
            last_hash = row.row_hash.clone();
            cursor = row.id;
        }
        if failure.is_some() || batch_len < VERIFY_BATCH as usize {
            break;
        }
    }

    if failure.is_none() {
        if rows < head_row_count {
            failure = Some(("truncated", head_last_id));
        } else if rows > head_row_count || last_id != head_last_id || last_hash != head_last_hash {
            failure = Some(("head_mismatch", head_last_id));
        }
    }
    tx.commit().await?;

    let intact = failure.is_none();
    let (reason, at_id) = match failure {
        Some((reason, id)) => (Some(reason.to_owned()), Some(id)),
        None => (None, None),
    };
    Ok(VerifyReport {
        intact,
        rows,
        legacy_rows,
        head_hash: head_last_hash,
        last_id: head_last_id,
        reason,
        at_id,
    })
}

/// Filtered listing, newest first (parity with `api/routes/audit.py`).
pub async fn list_filtered(
    pool: &PgPool,
    vm_id: Option<Uuid>,
    event_type: Option<&str>,
    limit: i64,
) -> Result<Vec<AuditLog>, DbError> {
    list_filtered_scoped(pool, vm_id, event_type, limit, None, None).await
}

/// Filtered listing restricted to `allowed_vm_ids` (`None` = unrestricted).
///
/// A scoped caller only sees rows for their accessible VMs; without an
/// explicit `vm_id`, their own non-VM rows (actor type user or agent) are
/// included as well.
pub async fn list_filtered_scoped(
    pool: &PgPool,
    vm_id: Option<Uuid>,
    event_type: Option<&str>,
    limit: i64,
    allowed_vm_ids: Option<&[Uuid]>,
    actor_id: Option<&str>,
) -> Result<Vec<AuditLog>, DbError> {
    let Some(allowed_vm_ids) = allowed_vm_ids else {
        let rows = sqlx::query_as::<_, AuditLog>(&format!(
            "SELECT {COLUMNS} FROM audit_log \
             WHERE ($1::uuid IS NULL OR vm_id = $1) \
               AND ($2::text IS NULL OR event_type = $2) \
             ORDER BY id DESC LIMIT $3"
        ))
        .bind(vm_id)
        .bind(event_type)
        .bind(limit)
        .fetch_all(pool)
        .await?;
        return Ok(rows);
    };

    let rows = if let Some(vm_id) = vm_id {
        sqlx::query_as::<_, AuditLog>(&format!(
            "SELECT {COLUMNS} FROM audit_log \
             WHERE vm_id = $1 AND vm_id = ANY($2) \
               AND ($3::text IS NULL OR event_type = $3) \
             ORDER BY id DESC LIMIT $4"
        ))
        .bind(vm_id)
        .bind(allowed_vm_ids.to_vec())
        .bind(event_type)
        .bind(limit)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, AuditLog>(&format!(
            "SELECT {COLUMNS} FROM audit_log \
             WHERE (vm_id = ANY($1) \
                    OR (vm_id IS NULL AND actor_type IN ('user', 'agent') AND actor_id = $2)) \
               AND ($3::text IS NULL OR event_type = $3) \
             ORDER BY id DESC LIMIT $4"
        ))
        .bind(allowed_vm_ids.to_vec())
        .bind(actor_id)
        .bind(event_type)
        .bind(limit)
        .fetch_all(pool)
        .await?
    };
    Ok(rows)
}

/// The whole chain in insertion order (for `verify_chain`).
#[cfg(test)]
pub async fn get_all_ordered(pool: &PgPool) -> Result<Vec<AuditLog>, DbError> {
    let rows =
        sqlx::query_as::<_, AuditLog>(&format!("SELECT {COLUMNS} FROM audit_log ORDER BY id ASC"))
            .fetch_all(pool)
            .await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_fields_match_python_dict() {
        let mut e = AuditNew::new(ActorType::User, "alice", "vm.approve");
        e.vm_id = Some(Uuid::nil());
        e.action_name = Some("reboot".into());
        e.exit_code = Some(0);
        e.detail = serde_json::json!({"ok": true});

        let f = e.hash_fields();
        assert_eq!(f["actor_type"], "user");
        assert_eq!(f["actor_id"], "alice");
        assert_eq!(f["event_type"], "vm.approve");
        // Python: str(vm_id) → hyphenated uuid string; None → null.
        assert_eq!(f["vm_id"], Uuid::nil().to_string());
        assert_eq!(f["action_name"], "reboot");
        assert_eq!(f["exit_code"], 0);
        assert_eq!(f["detail"]["ok"], true);
        assert!(f["command"].is_null());
        assert!(f["source_ip"].is_null());

        let e2 = AuditNew::new(ActorType::System, "sched", "scheduled_action");
        assert!(e2.hash_fields()["vm_id"].is_null());
    }

    #[test]
    fn genesis_is_64_zeros() {
        assert_eq!(GENESIS_HASH.len(), 64);
        assert!(GENESIS_HASH.chars().all(|c| c == '0'));
    }

    #[test]
    fn audit_json_is_snake_case_with_int_id() {
        let row = AuditLog {
            id: 42,
            ts: Utc::now(),
            actor_type: ActorType::Agent,
            actor_id: "worker-1".into(),
            event_type: "task.result".into(),
            vm_id: None,
            action_name: None,
            command: None,
            result_status: Some("succeeded".into()),
            exit_code: Some(0),
            detail: serde_json::json!({}),
            source_ip: None,
            prev_hash: GENESIS_HASH.into(),
            row_hash: "abc".into(),
            hash_version: 1,
        };
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["id"], 42);
        assert_eq!(v["actor_type"], "agent");
        assert_eq!(v["result_status"], "succeeded");
    }

    #[tokio::test]
    async fn live_verify_pages_5000_rows_and_reports_the_tampered_row() {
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

        let base = truncate_to_micros(Utc::now() - chrono::Duration::days(1));
        let mut tx = pool.begin().await.unwrap();
        let mut prev = GENESIS_HASH.to_owned();
        let mut last_id = 0i64;
        let mut tamper_id = 0i64;
        for n in 1..=5000i64 {
            let ts = base + chrono::Duration::microseconds(n);
            let mut new = AuditNew::new(ActorType::System, "seed", "row");
            new.detail = serde_json::json!({"n": n});
            let fields = new.hash_fields_versioned(ts, HASH_VERSION_CHAINED);
            let row_hash = crate::security::audit::compute_row_hash(&prev, &fields);
            let (id,): (i64,) = sqlx::query_as(
                "INSERT INTO audit_log (ts, actor_type, actor_id, event_type, vm_id, \
                 action_name, command, result_status, exit_code, detail, source_ip, \
                 prev_hash, row_hash, hash_version) \
                 VALUES ($1, $2, $3, $4, NULL, NULL, NULL, NULL, NULL, $5, NULL, $6, $7, $8) \
                 RETURNING id",
            )
            .bind(ts)
            .bind(new.actor_type)
            .bind(&new.actor_id)
            .bind(&new.event_type)
            .bind(&new.detail)
            .bind(&prev)
            .bind(&row_hash)
            .bind(HASH_VERSION_CHAINED)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            prev = row_hash;
            last_id = id;
            if n == 4321 {
                tamper_id = id;
            }
        }
        sqlx::query(
            "UPDATE audit_chain_head SET row_count = $1, last_id = $2, last_hash = $3, \
             updated_at = now() WHERE id = 1",
        )
        .bind(5000i64)
        .bind(last_id)
        .bind(&prev)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let ok = verify_chain_report(&pool).await.unwrap();
        assert!(ok.intact, "5000-row chain verifies: {ok:?}");
        assert_eq!(ok.rows, 5000);
        assert_eq!(ok.last_id, last_id);

        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("UPDATE audit_log SET event_type = 'tampered' WHERE id = $1")
            .bind(tamper_id)
            .execute(&pool)
            .await
            .unwrap();
        let bad = verify_chain_report(&pool).await.unwrap();
        assert!(!bad.intact, "tampering must be detected: {bad:?}");
        assert_eq!(bad.reason.as_deref(), Some("broken_link"));
        assert_eq!(bad.at_id, Some(tamper_id), "tamper reported at row 4321");
        assert_eq!(
            bad.rows, 4321,
            "verification stopped at the altered page row"
        );
    }

    #[test]
    fn hash_v2_commits_to_microsecond_ts_and_version() {
        let new = AuditNew::new(ActorType::User, "alice", "login");
        let ts = DateTime::parse_from_rfc3339("2026-12-20T12:34:56.123456789Z")
            .unwrap()
            .with_timezone(&Utc);
        let ts = truncate_to_micros(ts);
        let fields = new.hash_fields_versioned(ts, HASH_VERSION_CHAINED);
        assert_eq!(fields["ts"], "2026-12-20T12:34:56.123456Z");
        assert_eq!(fields["hash_version"], 2);
        let legacy = new.hash_fields_versioned(ts, HASH_VERSION_LEGACY);
        assert!(legacy.get("ts").is_none());
        assert!(legacy.get("hash_version").is_none());
    }

    #[tokio::test]
    async fn audit_log_is_append_only_at_the_database_layer() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 2).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");

        let row = append_chained(&pool, AuditNew::new(ActorType::User, "alice", "login"))
            .await
            .expect("insert accepted");

        let update = sqlx::query("UPDATE audit_log SET event_type = 'tampered' WHERE id = $1")
            .bind(row.id)
            .execute(&pool)
            .await
            .expect_err("UPDATE must be refused");
        assert!(
            update.to_string().contains("append-only"),
            "clear update error: {update}"
        );

        let delete = sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(row.id)
            .execute(&pool)
            .await
            .expect_err("DELETE must be refused");
        assert!(
            delete.to_string().contains("append-only"),
            "clear delete error: {delete}"
        );

        let truncate = sqlx::query("TRUNCATE audit_log")
            .execute(&pool)
            .await
            .expect_err("TRUNCATE must be refused");
        assert!(
            truncate.to_string().contains("append-only"),
            "clear truncate error: {truncate}"
        );

        let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_log")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1, "the inserted row is intact");
    }
}
