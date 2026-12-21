//! `tasks` — the DB-backed work queue. Mirrors `app/models/task.py` and the
//! dispatch/result/sweep semantics of `app/services/tasks.py`.
//!
//! Business rules (action catalogs, exec-mode gating, SSRF-validated release
//! URLs) stay in the service layer; what lives here is the queue itself:
//! idempotent inserts, the `FOR UPDATE SKIP LOCKED` claim, result recording and
//! the timeout sweep.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use uuid::Uuid;

use crate::db::DbError;

use super::enums::{ActorType, ExecMode, TaskStatus, TaskType, UserRole, VMState};

/// Internal task authors allowed without a user row.
pub const INTERNAL_TASK_AUTHORS: &[&str] = &[
    "hermes",
    "system",
    "system:auto-enroll",
    "system:auto-approve",
    "system:post-approve",
    "auto-update",
];

/// A queued task cancelled at claim time because its authorization changed.
#[derive(Debug, Clone)]
pub struct CancelledTask {
    pub id: Uuid,
    pub reason: String,
}

/// Result of a claim: the task handed to the worker (if any) and the tasks
/// cancelled while looking for one.
#[derive(Debug, Clone, Default)]
pub struct ClaimResult {
    pub task: Option<Task>,
    pub cancelled: Vec<CancelledTask>,
    /// True when the cancellation batch limit was reached and more pending
    /// tasks may be cancelled by an immediate follow-up claim.
    pub more: bool,
}

/// At most this many stale tasks are cancelled in one claim transaction.
pub const MAX_CLAIM_CANCELLATIONS: usize = 50;

const COLUMNS: &str = "id, vm_id, type, action_name, payload, status, stdout, stderr, exit_code, \
                      error, retries, created_by, idempotency_key, dispatched_at, started_at, \
                      finished_at, created_at, updated_at, output_deleted";

/// A queued (or running/finished) unit of work for one VM.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Task {
    pub id: Uuid,
    pub vm_id: Uuid,
    #[sqlx(rename = "type")]
    #[serde(rename = "type")]
    pub task_type: TaskType,
    pub action_name: Option<String>,
    /// argv / command / timeout etc. (size-capped before insert).
    pub payload: serde_json::Value,
    pub status: TaskStatus,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub retries: i32,
    pub created_by: String,
    pub idempotency_key: Option<String>,
    pub dispatched_at: Option<DateTime<Utc>>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// True once retention wiped the stored output and browser steps.
    #[serde(default)]
    pub output_deleted: bool,
}

/// Generic insert payload (all typed `create_*` helpers funnel here).
#[derive(Debug, Clone)]
pub struct TaskNew {
    pub vm_id: Uuid,
    pub task_type: TaskType,
    pub action_name: Option<String>,
    pub payload: serde_json::Value,
    pub created_by: String,
    pub idempotency_key: Option<String>,
}

/// Inputs for `create_action_task`.
#[derive(Debug, Clone)]
pub struct ActionTaskNew {
    pub vm_id: Uuid,
    pub action_name: String,
    pub params: serde_json::Value,
    pub timeout_seconds: i64,
    pub created_by: String,
    pub idempotency_key: Option<String>,
}

/// Inputs for `create_command_task`.
#[derive(Debug, Clone)]
pub struct CommandTaskNew {
    pub vm_id: Uuid,
    pub command: String,
    pub timeout_seconds: i64,
    pub created_by: String,
    pub idempotency_key: Option<String>,
}

/// Inputs for `create_update_task`. `urls` is the SSRF-validated release-URL
/// object from `versioning.build_release_urls` (e.g. `{"download_url": ...}`).
#[derive(Debug, Clone)]
pub struct UpdateTaskNew {
    pub vm_id: Uuid,
    pub target_version: String,
    pub urls: serde_json::Value,
    pub created_by: String,
}

/// Inputs for `create_browser_task`: the raw `steps` array plus the whole-task
/// timeout. Step semantics are validated here (shape, count, action presence,
/// navigate URL scheme); the worker re-validates every field before executing
/// (defense in depth — a hostile hub must not be able to smuggle a step in).
#[derive(Debug, Clone)]
pub struct BrowserTaskNew {
    pub vm_id: Uuid,
    pub steps: serde_json::Value,
    pub timeout_seconds: i64,
    pub created_by: String,
    pub idempotency_key: Option<String>,
}

/// `steps` must be a non-empty JSON array of at most this many entries.
pub const MAX_BROWSER_STEPS: usize = 50;
/// The serialized `{"steps": [...], "timeout": N}` payload is capped.
pub const MAX_BROWSER_PAYLOAD_BYTES: usize = 64 * 1024;
/// `navigate` URLs are capped and must be http(s)://.
pub const MAX_BROWSER_URL_CHARS: usize = 2048;
/// CSS selectors are capped.
pub const MAX_BROWSER_SELECTOR_CHARS: usize = 512;
/// The text typed by a `type` step is capped.
pub const MAX_BROWSER_TEXT_BYTES: usize = 10 * 1024;
/// The JavaScript of an `eval` step is capped.
pub const MAX_BROWSER_JS_BYTES: usize = 64 * 1024;
/// The text awaited by a `wait_for_text` step is capped.
pub const MAX_BROWSER_WAIT_TEXT_CHARS: usize = 512;

/// The step actions the hub accepts — the same 17 the worker can execute.
/// A step naming anything else is refused at the API boundary (400) instead
/// of being queued and failing on the worker.
pub const BROWSER_ACTIONS: &[&str] = &[
    "navigate",
    "click",
    "type",
    "press_key",
    "hover",
    "scroll",
    "eval",
    "set_viewport",
    "screenshot",
    "pdf",
    "get_text",
    "get_html",
    "title",
    "wait_for",
    "wait_for_text",
    "get_cookies",
    "set_cookies",
];

/// The named keys a `press_key` step accepts (a single ASCII graphic
/// character is accepted too).
pub const BROWSER_NAMED_KEYS: &[&str] = &[
    "enter",
    "tab",
    "escape",
    "backspace",
    "delete",
    "home",
    "end",
    "pageup",
    "pagedown",
    "arrowup",
    "arrowdown",
    "arrowleft",
    "arrowright",
];

/// `http://` or `https://` followed by at least one printable-ASCII
/// character, none of them whitespace/control — the scheme gate for
/// `navigate` steps. file://, javascript:, data: and friends are refused
/// here and again in the worker before Obscura ever sees them. (Hand-rolled:
/// linking the regex crate into the hub binary for one anchored match cost
/// ~570 KiB; the worker applies the byte-for-byte same rule.)
fn navigate_url_allowed(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return false;
    };
    !rest.is_empty()
        && url.chars().count() <= MAX_BROWSER_URL_CHARS
        && url.chars().all(|c| ('\x21'..='\x7e').contains(&c))
}

/// Validate a browser `steps` array, returning the step count. Rules:
/// non-empty array, ≤ [`MAX_BROWSER_STEPS`] steps, every step an object whose
/// `action` is one of [`BROWSER_ACTIONS`], and every action's own required
/// fields present and within their caps (a `navigate` step needs an http(s)
/// URL of at most [`MAX_BROWSER_URL_CHARS`] characters, a `click`/`hover`/
/// `wait_for` step a selector, a `type` step a selector and a text, an `eval`
/// step some JavaScript, and so on). Returns a human-readable reason on
/// failure (rendered as the 400 detail by the route).
///
/// This is the hub's canonical gate: a step the worker could not execute is
/// refused here (400) instead of being queued and failing on the worker.
pub fn validate_browser_steps(steps: &serde_json::Value) -> Result<usize, String> {
    let Some(items) = steps.as_array() else {
        return Err("steps must be a JSON array".into());
    };
    if items.is_empty() {
        return Err("steps must contain at least one step".into());
    }
    if items.len() > MAX_BROWSER_STEPS {
        return Err(format!("steps must have at most {MAX_BROWSER_STEPS} items"));
    }
    for (i, step) in items.iter().enumerate() {
        let n = i + 1;
        let Some(obj) = step.as_object() else {
            return Err(format!("step {n} must be a JSON object"));
        };
        let action = obj
            .get("action")
            .and_then(serde_json::Value::as_str)
            .filter(|a| !a.is_empty());
        let Some(action) = action else {
            return Err(format!("step {n} has no action"));
        };
        if !BROWSER_ACTIONS.contains(&action) {
            return Err(format!(
                "step {n}: unknown action \"{action}\" (expected one of: {})",
                BROWSER_ACTIONS.join(", ")
            ));
        }
        let field = |name: &str| obj.get(name).and_then(serde_json::Value::as_str);
        match action {
            "navigate" => {
                let url = field("url").unwrap_or("");
                if !navigate_url_allowed(url) {
                    return Err(format!(
                        "step {n} navigate url must be http(s):// and at most {MAX_BROWSER_URL_CHARS} characters"
                    ));
                }
            }
            "click" | "hover" | "wait_for" => {
                let Some(sel) = field("selector").filter(|s| !s.is_empty()) else {
                    return Err(format!("step {n}: {action} requires selector"));
                };
                if sel.chars().count() > MAX_BROWSER_SELECTOR_CHARS {
                    return Err(format!(
                        "step {n}: selector exceeds {MAX_BROWSER_SELECTOR_CHARS} chars"
                    ));
                }
            }
            "type" => {
                let Some(sel) = field("selector").filter(|s| !s.is_empty()) else {
                    return Err(format!("step {n}: type requires selector"));
                };
                if sel.chars().count() > MAX_BROWSER_SELECTOR_CHARS {
                    return Err(format!(
                        "step {n}: selector exceeds {MAX_BROWSER_SELECTOR_CHARS} chars"
                    ));
                }
                let Some(text) = field("text") else {
                    return Err(format!("step {n}: type requires text"));
                };
                if text.len() > MAX_BROWSER_TEXT_BYTES {
                    return Err(format!(
                        "step {n}: text exceeds {} KiB",
                        MAX_BROWSER_TEXT_BYTES / 1024
                    ));
                }
            }
            "eval" => {
                let Some(js) = field("js").filter(|s| !s.is_empty()) else {
                    return Err(format!("step {n}: eval requires js"));
                };
                if js.len() > MAX_BROWSER_JS_BYTES {
                    return Err(format!(
                        "step {n}: js exceeds {} KiB",
                        MAX_BROWSER_JS_BYTES / 1024
                    ));
                }
            }
            "press_key" => {
                let Some(key) = field("key") else {
                    return Err(format!("step {n}: press_key requires key"));
                };
                let named = BROWSER_NAMED_KEYS.contains(&key.to_lowercase().as_str());
                let single = key.len() == 1 && (0x20..=0x7e).contains(&key.as_bytes()[0]);
                if !(named || single) {
                    return Err(format!(
                        "step {n}: press_key key must be a named key or a single ASCII char"
                    ));
                }
            }
            "scroll" => {
                let sel = field("selector");
                let to = field("to");
                let ok = match (sel, to) {
                    (Some(s), None) => s.chars().count() <= MAX_BROWSER_SELECTOR_CHARS,
                    (None, Some(t)) => t == "top" || t == "bottom",
                    _ => false,
                };
                if !ok {
                    return Err(format!(
                        "step {n}: scroll takes either selector or to (top|bottom)"
                    ));
                }
            }
            "set_viewport" => {
                let w = obj.get("width").and_then(serde_json::Value::as_u64);
                let h = obj.get("height").and_then(serde_json::Value::as_u64);
                let ok = matches!((w, h), (Some(w), Some(h)) if (200..=5000).contains(&w) && (200..=5000).contains(&h));
                if !ok {
                    return Err(format!(
                        "step {n}: set_viewport requires width and height (200-5000)"
                    ));
                }
            }
            "wait_for_text" => {
                let Some(text) = field("text").filter(|s| !s.is_empty()) else {
                    return Err(format!("step {n}: wait_for_text requires text"));
                };
                if text.chars().count() > MAX_BROWSER_WAIT_TEXT_CHARS {
                    return Err(format!(
                        "step {n}: text exceeds {MAX_BROWSER_WAIT_TEXT_CHARS} chars"
                    ));
                }
            }
            "set_cookies" => {
                let Some(cookies) = obj.get("cookies").and_then(serde_json::Value::as_array) else {
                    return Err(format!("step {n}: set_cookies requires a cookies array"));
                };
                if cookies.is_empty() || cookies.len() > 20 {
                    return Err(format!("step {n}: set_cookies takes 1-20 cookies"));
                }
                for (ci, spec) in cookies.iter().enumerate() {
                    let Some(c) = spec.as_object() else {
                        return Err(format!("step {n}: cookie {} must be an object", ci + 1));
                    };
                    let name = c
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let value = c
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let url = c
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    if name.is_empty() || name.chars().count() > 256 {
                        return Err(format!(
                            "step {n}: cookie {} name must be 1-256 chars",
                            ci + 1
                        ));
                    }
                    if value.len() > 4 * 1024 {
                        return Err(format!("step {n}: cookie {} value exceeds 4 KiB", ci + 1));
                    }
                    if !navigate_url_allowed(url) {
                        return Err(format!(
                            "step {n}: cookie {} url must be http(s)://",
                            ci + 1
                        ));
                    }
                }
            }
            "screenshot" => {
                if let Some(format) = field("format") {
                    if format != "jpeg" && format != "png" {
                        return Err(format!(
                            "step {n}: screenshot format must be jpeg or png (got {format:?})"
                        ));
                    }
                }
            }
            "pdf" => {
                for (name, raw) in [
                    ("paper_width", obj.get("paper_width")),
                    ("paper_height", obj.get("paper_height")),
                ] {
                    if let Some(value) = raw.and_then(serde_json::Value::as_f64) {
                        if !(1.0..=100.0).contains(&value) {
                            return Err(format!("step {n}: pdf {name} must be 1-100 inches"));
                        }
                    }
                }
            }
            // Parameterless reads/captures.
            "get_text" | "get_html" | "title" | "get_cookies" => {}
            other => {
                return Err(format!("step {n}: unknown action \"{other}\""));
            }
        }
    }
    Ok(items.len())
}

/// Queue a browser-automation task. Payload: `{"steps": [...], "timeout": s}`
/// (validated by [`validate_browser_steps`]; the total payload is capped at
/// [`MAX_BROWSER_PAYLOAD_BYTES`]).
pub async fn create_browser_task(pool: &PgPool, new: BrowserTaskNew) -> Result<Task, DbError> {
    let mut tx = pool.begin().await?;
    let task = create_browser_task_in(&mut tx, new).await?;
    tx.commit().await?;
    Ok(task)
}

/// Transactional variant of [`create_browser_task`].
pub async fn create_browser_task_in(
    tx: &mut Transaction<'_, Postgres>,
    new: BrowserTaskNew,
) -> Result<Task, DbError> {
    // Defense in depth: the service layer validated the same rules (and
    // answers with a 400); this re-check keeps the queue itself honest.
    validate_browser_steps(&new.steps)
        .map_err(|detail| DbError::Invalid(format!("invalid browser steps: {detail}")))?;
    let payload = serde_json::json!({
        "steps": new.steps,
        "timeout": new.timeout_seconds,
    });
    if payload.to_string().len() > MAX_BROWSER_PAYLOAD_BYTES {
        return Err(DbError::Invalid(format!(
            "browser task payload exceeds {MAX_BROWSER_PAYLOAD_BYTES} bytes"
        )));
    }
    insert_idempotent_in(
        tx,
        TaskNew {
            vm_id: new.vm_id,
            task_type: TaskType::Browser,
            action_name: None,
            payload,
            created_by: new.created_by,
            idempotency_key: new.idempotency_key,
        },
    )
    .await
}

/// Inputs for `create_browser_install_task`: the hub-pinned engine release
/// the worker downloads (from the fleet settings row).
#[derive(Debug, Clone)]
pub struct BrowserInstallTaskNew {
    pub vm_id: Uuid,
    /// The pinned release tag (`engine_version_allowed`), e.g. `v0.2.4`.
    pub version: String,
    /// Per-arch pinned SHA-256 map: `{"amd64": "…", "arm64": "…"}`.
    pub sha256: serde_json::Value,
    pub created_by: String,
}

/// `browser_install` payloads are tiny; the SHA map may not grow past this.
pub const MAX_BROWSER_SHA_ENTRIES: usize = 8;

/// A pinned engine version becomes a directory name on the worker, so it
/// must be path-safe: `v` + 1..=32 chars of `[A-Za-z0-9._-]`, no `..`, no
/// leading dot. The worker applies the byte-for-byte same gate before
/// building its download URL.
pub fn engine_version_allowed(version: &str) -> bool {
    if !version.starts_with('v') || version.len() > 33 || version.len() < 3 {
        return false;
    }
    let rest = &version[1..];
    if rest.starts_with('.') || rest.contains("..") {
        return false;
    }
    rest.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Queue a `browser_install` task. Payload: `{"version": "v…", "sha256":
/// {"amd64": "…", "arm64": "…"}}` — the pinned release coordinates from the
/// fleet settings, re-validated here (defense in depth: the settings write
/// path validated the same rules).
pub async fn create_browser_install_task(
    pool: &PgPool,
    new: BrowserInstallTaskNew,
) -> Result<Task, DbError> {
    let mut tx = pool.begin().await?;
    let task = create_browser_install_task_in(&mut tx, new).await?;
    tx.commit().await?;
    Ok(task)
}

/// Transactional variant of [`create_browser_install_task`].
pub async fn create_browser_install_task_in(
    tx: &mut Transaction<'_, Postgres>,
    new: BrowserInstallTaskNew,
) -> Result<Task, DbError> {
    if !engine_version_allowed(&new.version) {
        return Err(DbError::Invalid(
            "invalid browser engine version (expected a v-prefixed tag, e.g. v0.2.4)".into(),
        ));
    }
    let Some(entries) = new.sha256.as_object() else {
        return Err(DbError::Invalid(
            "browser engine sha256 must be a map of arch → hex digest".into(),
        ));
    };
    if entries.is_empty() || entries.len() > MAX_BROWSER_SHA_ENTRIES {
        return Err(DbError::Invalid(format!(
            "browser engine sha256 must have 1..={MAX_BROWSER_SHA_ENTRIES} entries"
        )));
    }
    for (arch, digest) in entries {
        let valid = arch.chars().all(|c| c.is_ascii_alphanumeric())
            && digest
                .as_str()
                .map(|d| d.len() == 64 && d.chars().all(|c| c.is_ascii_hexdigit()))
                == Some(true);
        if !valid {
            return Err(DbError::Invalid(format!(
                "browser engine sha256 entry {arch:?} must map to 64 hex characters"
            )));
        }
    }
    insert_idempotent_in(
        tx,
        TaskNew {
            vm_id: new.vm_id,
            task_type: TaskType::BrowserInstall,
            action_name: None,
            payload: serde_json::json!({
                "version": new.version,
                "sha256": new.sha256,
            }),
            created_by: new.created_by,
            idempotency_key: None,
        },
    )
    .await
}

/// Outcome of `submit_result`: the task row and whether it actually changed.
#[derive(Debug, Clone)]
pub struct SubmitOutcome {
    pub task: Task,
    pub changed: bool,
}

/// Inputs for `submit_result`.
#[derive(Debug, Clone)]
pub struct SubmitResult {
    pub task_id: Uuid,
    pub vm_id: Uuid,
    pub status: TaskStatus,
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub error: Option<String>,
    /// Cap for each output field (`max_output_bytes` in settings).
    pub output_cap_bytes: usize,
}

/// Parameters for `sweep_timeouts`.
#[derive(Debug, Clone, Copy)]
pub struct SweepConfig {
    /// Minimum dispatch grace before a task is swept (Python:
    /// `default_task_timeout_seconds * 2 + 30`); per-task delays can be longer.
    pub grace_seconds: i64,
    /// Tasks whose retry count exceeds this are dead-lettered
    /// (`task_dead_letter_retries`).
    pub dead_letter_retries: i32,
}

/// Outcome of `sweep_timeouts`.
#[derive(Debug, Clone, Default)]
pub struct SweepResult {
    pub swept: usize,
    pub dead_lettered: Vec<Uuid>,
    pub failed: Vec<Uuid>,
    pub requeued_vm_ids: Vec<Uuid>,
}

pub async fn get_by_id(pool: &PgPool, id: Uuid) -> Result<Option<Task>, DbError> {
    let row = sqlx::query_as::<_, Task>(&format!("SELECT {COLUMNS} FROM tasks WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row)
}

/// Existing task for (vm_id, created_by, idempotency_key), if any.
pub async fn find_idempotent(
    pool: &PgPool,
    vm_id: Uuid,
    created_by: &str,
    idempotency_key: &str,
) -> Result<Option<Task>, DbError> {
    let row = sqlx::query_as::<_, Task>(&format!(
        "SELECT {COLUMNS} FROM tasks \
         WHERE vm_id = $1 AND created_by = $2 AND idempotency_key = $3"
    ))
    .bind(vm_id)
    .bind(created_by)
    .bind(idempotency_key)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

fn same_idempotent_task(existing: &Task, new: &TaskNew) -> bool {
    existing.task_type == new.task_type
        && existing.action_name == new.action_name
        && existing.payload == new.payload
}

fn idempotency_conflict() -> DbError {
    DbError::Conflict("idempotency_key was already used for a different task".into())
}

/// Insert a task, returning the existing one if a concurrent insert won the
/// race. The partial unique index `uq_tasks_vm_idempotency` makes the DB the
/// authority (parity with `tasks_service._insert_idempotent`).
pub async fn insert_idempotent(pool: &PgPool, new: TaskNew) -> Result<Task, DbError> {
    let mut tx = pool.begin().await?;
    let task = insert_idempotent_in(&mut tx, new).await?;
    tx.commit().await?;
    Ok(task)
}

/// Insert a task inside the caller's transaction. The unique key is scoped to
/// `(vm_id, created_by)`; replaying the same key with different content is a
/// conflict instead of silently returning the original task.
pub async fn insert_idempotent_in(
    tx: &mut Transaction<'_, Postgres>,
    new: TaskNew,
) -> Result<Task, DbError> {
    let now = Utc::now();
    // Same lock order as revoke, claim and sweep: vms first, then tasks.
    let vm_row: Option<(VMState,)> =
        sqlx::query_as("SELECT state FROM vms WHERE id = $1 FOR SHARE")
            .bind(new.vm_id)
            .fetch_optional(&mut **tx)
            .await?;
    if matches!(vm_row, Some((VMState::Revoked,))) {
        return Err(DbError::VmRevoked);
    }
    if let Some(key) = new.idempotency_key.as_deref() {
        let existing = sqlx::query_as::<_, Task>(&format!(
            "SELECT {COLUMNS} FROM tasks \
             WHERE vm_id = $1 AND created_by = $2 AND idempotency_key = $3"
        ))
        .bind(new.vm_id)
        .bind(&new.created_by)
        .bind(key)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(existing) = existing {
            return if same_idempotent_task(&existing, &new) {
                Ok(existing)
            } else {
                Err(idempotency_conflict())
            };
        }
    }
    let inserted = sqlx::query_as::<_, Task>(&format!(
        "INSERT INTO tasks (id, vm_id, type, action_name, payload, status, stdout, stderr, \
         exit_code, error, retries, created_by, idempotency_key, dispatched_at, started_at, \
         finished_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 'pending'::task_status, NULL, NULL, NULL, NULL, 0, \
         $6, $7, NULL, NULL, NULL, $8, $8) \
         ON CONFLICT (vm_id, created_by, idempotency_key) \
           WHERE idempotency_key IS NOT NULL DO NOTHING \
         RETURNING {COLUMNS}"
    ))
    .bind(Uuid::new_v4())
    .bind(new.vm_id)
    .bind(new.task_type)
    .bind(&new.action_name)
    .bind(&new.payload)
    .bind(&new.created_by)
    .bind(&new.idempotency_key)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(task) = inserted {
        return Ok(task);
    }
    // A concurrent insert with the same key won: compare its content.
    if let Some(key) = new.idempotency_key.as_deref() {
        let existing = sqlx::query_as::<_, Task>(&format!(
            "SELECT {COLUMNS} FROM tasks \
             WHERE vm_id = $1 AND created_by = $2 AND idempotency_key = $3"
        ))
        .bind(new.vm_id)
        .bind(&new.created_by)
        .bind(key)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(existing) = existing {
            return if same_idempotent_task(&existing, &new) {
                Ok(existing)
            } else {
                Err(idempotency_conflict())
            };
        }
    }
    Err(DbError::Conflict("task insert conflicted".into()))
}

/// Payload of an admin-defined custom action task:
/// `{"action": <name>, "commands": [...], "timeout": <s>}`.
pub fn custom_action_payload(
    action_name: &str,
    commands: &serde_json::Value,
    timeout_seconds: i64,
) -> serde_json::Value {
    serde_json::json!({
        "action": action_name,
        "commands": commands,
        "timeout": timeout_seconds,
    })
}

/// Queue a named action. Payload shape (parity with `create_action_task`):
/// `{"action": <name>, "params": {...}, "timeout": <s>}`.
pub async fn create_action_task(pool: &PgPool, new: ActionTaskNew) -> Result<Task, DbError> {
    let mut tx = pool.begin().await?;
    let task = create_action_task_in(&mut tx, new).await?;
    tx.commit().await?;
    Ok(task)
}

/// Transactional variant of [`create_action_task`].
pub async fn create_action_task_in(
    tx: &mut Transaction<'_, Postgres>,
    new: ActionTaskNew,
) -> Result<Task, DbError> {
    let payload = serde_json::json!({
        "action": new.action_name,
        "params": new.params,
        "timeout": new.timeout_seconds,
    });
    insert_idempotent_in(
        tx,
        TaskNew {
            vm_id: new.vm_id,
            task_type: TaskType::Action,
            action_name: Some(new.action_name),
            payload,
            created_by: new.created_by,
            idempotency_key: new.idempotency_key,
        },
    )
    .await
}

/// Queue a free-form command. Payload: `{"command": <str>, "timeout": <s>}`.
pub async fn create_command_task(pool: &PgPool, new: CommandTaskNew) -> Result<Task, DbError> {
    let mut tx = pool.begin().await?;
    let task = create_command_task_in(&mut tx, new).await?;
    tx.commit().await?;
    Ok(task)
}

/// Transactional variant of [`create_command_task`].
pub async fn create_command_task_in(
    tx: &mut Transaction<'_, Postgres>,
    new: CommandTaskNew,
) -> Result<Task, DbError> {
    let payload = serde_json::json!({
        "command": new.command,
        "timeout": new.timeout_seconds,
    });
    insert_idempotent_in(
        tx,
        TaskNew {
            vm_id: new.vm_id,
            task_type: TaskType::Command,
            action_name: None,
            payload,
            created_by: new.created_by,
            idempotency_key: new.idempotency_key,
        },
    )
    .await
}

fn update_task_new(new: UpdateTaskNew, idempotency_key: Option<String>) -> TaskNew {
    let mut payload = serde_json::Map::new();
    payload.insert(
        "target_version".into(),
        serde_json::Value::String(new.target_version),
    );
    if let Some(obj) = new.urls.as_object() {
        payload.extend(obj.clone());
    }
    TaskNew {
        vm_id: new.vm_id,
        task_type: TaskType::Update,
        action_name: Some("update_worker".into()),
        payload: serde_json::Value::Object(payload),
        created_by: new.created_by,
        idempotency_key,
    }
}

/// Queue a self-update. Payload: `{"target_version": <v>, **urls}`.
pub async fn create_update_task(pool: &PgPool, new: UpdateTaskNew) -> Result<Task, DbError> {
    let mut tx = pool.begin().await?;
    let task = create_update_task_in(&mut tx, new).await?;
    tx.commit().await?;
    Ok(task)
}

/// Transactional variant of [`create_update_task`].
pub async fn create_update_task_in(
    tx: &mut Transaction<'_, Postgres>,
    new: UpdateTaskNew,
) -> Result<Task, DbError> {
    create_update_task_with_key_in(tx, new, None).await
}

/// Transactional self-update carrying an idempotency key (`update_worker`
/// action requests).
pub async fn create_update_task_with_key_in(
    tx: &mut Transaction<'_, Postgres>,
    new: UpdateTaskNew,
    idempotency_key: Option<String>,
) -> Result<Task, DbError> {
    insert_idempotent_in(tx, update_task_new(new, idempotency_key)).await
}

/// Queue a self-uninstall. Payload: `{"uninstall": true}`.
pub async fn create_uninstall_task(
    pool: &PgPool,
    vm_id: Uuid,
    created_by: impl Into<String>,
) -> Result<Task, DbError> {
    let mut tx = pool.begin().await?;
    let task = insert_idempotent_in(
        &mut tx,
        TaskNew {
            vm_id,
            task_type: TaskType::Uninstall,
            action_name: Some("uninstall".into()),
            payload: serde_json::json!({"uninstall": true}),
            created_by: created_by.into(),
            idempotency_key: None,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(task)
}

fn schedule_params_match(schedule: &serde_json::Value, task: Option<&serde_json::Value>) -> bool {
    fn normalize(value: Option<&serde_json::Value>) -> serde_json::Value {
        match value {
            None | Some(serde_json::Value::Null) => {
                serde_json::Value::Object(serde_json::Map::new())
            }
            Some(serde_json::Value::Object(map)) if map.is_empty() => {
                serde_json::Value::Object(serde_json::Map::new())
            }
            Some(other) => other.clone(),
        }
    }
    normalize(Some(schedule)) == normalize(task)
}

type ScheduleAuthorizationRow = (
    bool,
    String,
    Option<String>,
    Option<String>,
    serde_json::Value,
    String,
    Option<Uuid>,
    Option<Uuid>,
);

/// Re-check a queued task against the current VM, action, tag and author
/// state. Returns `None` when it may run, or a short refusal reason.
async fn task_still_authorized(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    vm_id: Uuid,
    exec_mode: ExecMode,
    browser_enabled: bool,
    task: &Task,
) -> Result<Option<String>, DbError> {
    let admin_only = matches!(
        task.task_type,
        TaskType::BrowserInstall | TaskType::Uninstall
    );
    match task.task_type {
        TaskType::Command => {
            if exec_mode != ExecMode::Unrestricted {
                return Ok(Some("exec_mode is not unrestricted".into()));
            }
        }
        TaskType::Action => {
            let name = task
                .action_name
                .as_deref()
                .or_else(|| task.payload.get("action").and_then(|v| v.as_str()))
                .unwrap_or("");
            if crate::routes::fleet::tasks::action_spec(name).is_none() {
                let row: Option<(Uuid, bool, serde_json::Value)> = sqlx::query_as(
                    "SELECT id, enabled, commands FROM custom_actions WHERE name = $1",
                )
                .bind(name)
                .fetch_optional(&mut **tx)
                .await?;
                let Some((action_id, enabled, commands)) = row else {
                    return Ok(Some("custom action not found".into()));
                };
                if !enabled {
                    return Ok(Some("custom action disabled".into()));
                }
                if !matches!(exec_mode, ExecMode::Custom | ExecMode::Unrestricted) {
                    return Ok(Some("exec_mode does not allow custom actions".into()));
                }
                let (allowed,): (bool,) = sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM custom_action_tags cat \
                     JOIN vm_tags vt ON vt.tag_id = cat.tag_id \
                     WHERE cat.action_id = $1 AND vt.vm_id = $2)",
                )
                .bind(action_id)
                .bind(vm_id)
                .fetch_one(&mut **tx)
                .await?;
                if !allowed {
                    return Ok(Some("custom action tags not allowed on this VM".into()));
                }
                let Some(payload_commands) = task.payload.get("commands") else {
                    return Ok(Some("custom action task has no commands".into()));
                };
                if payload_commands != &commands {
                    return Ok(Some("custom action commands changed".into()));
                }
            }
        }
        TaskType::Browser => {
            if !browser_enabled {
                return Ok(Some("browser automation disabled on this VM".into()));
            }
        }
        TaskType::BrowserInstall | TaskType::Update | TaskType::Uninstall => {}
    }

    let author = task.created_by.as_str();
    if INTERNAL_TASK_AUTHORS.contains(&author) {
        return Ok(None);
    }
    if let Some(schedule_id) = author.strip_prefix("schedule:") {
        let Ok(schedule_id) = Uuid::parse_str(schedule_id) else {
            return Ok(Some("invalid schedule author".into()));
        };
        let row: Option<ScheduleAuthorizationRow> = sqlx::query_as(
            "SELECT enabled, task_kind, command, action_name, params, target_kind, \
             target_vm_id, target_tag_id FROM scheduled_commands WHERE id = $1",
        )
        .bind(schedule_id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((
            enabled,
            task_kind,
            command,
            action_name,
            params,
            target_kind,
            target_vm_id,
            target_tag_id,
        )) = row
        else {
            return Ok(Some("schedule not found".into()));
        };
        if !enabled {
            return Ok(Some("schedule disabled".into()));
        }
        let content_matches = match (task_kind.as_str(), task.task_type) {
            ("command", TaskType::Command) => {
                let expected = command.as_deref().unwrap_or("");
                let actual = task
                    .payload
                    .get("command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                expected == actual
            }
            ("action", TaskType::Action) => {
                let expected_name = action_name.as_deref().unwrap_or("");
                let actual_name = task
                    .action_name
                    .as_deref()
                    .or_else(|| task.payload.get("action").and_then(|v| v.as_str()))
                    .unwrap_or("");
                if expected_name != actual_name {
                    false
                } else if crate::routes::fleet::tasks::action_spec(expected_name).is_some() {
                    schedule_params_match(&params, task.payload.get("params"))
                } else {
                    true
                }
            }
            _ => false,
        };
        if !content_matches {
            return Ok(Some("schedule changed".into()));
        }
        let targets_vm = match target_kind.as_str() {
            "vm" => target_vm_id == Some(vm_id),
            "tag" => match target_tag_id {
                Some(tag_id) => {
                    let (has_tag,): (bool,) = sqlx::query_as(
                        "SELECT EXISTS (SELECT 1 FROM vm_tags WHERE vm_id = $1 AND tag_id = $2)",
                    )
                    .bind(vm_id)
                    .bind(tag_id)
                    .fetch_one(&mut **tx)
                    .await?;
                    has_tag
                }
                None => false,
            },
            "all_active" => true,
            _ => false,
        };
        if !targets_vm {
            return Ok(Some("schedule no longer targets this VM".into()));
        }
        return Ok(None);
    }
    let Ok(user_id) = Uuid::parse_str(author) else {
        return Ok(Some("unknown task author".into()));
    };
    let row: Option<(bool, UserRole)> =
        sqlx::query_as("SELECT is_active, role FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some((is_active, role)) = row else {
        return Ok(Some("author not found".into()));
    };
    if !is_active {
        return Ok(Some("author inactive".into()));
    }
    if admin_only && role != UserRole::Admin {
        return Ok(Some("author is not an admin".into()));
    }
    if !matches!(role, UserRole::Admin | UserRole::Operator) {
        return Ok(Some("author role cannot run tasks".into()));
    }
    if role != UserRole::Admin {
        let (has_access,): (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM user_vm_access WHERE user_id = $1 AND vm_id = $2)",
        )
        .bind(user_id)
        .bind(vm_id)
        .fetch_one(&mut **tx)
        .await?;
        if !has_access {
            return Ok(Some("author has no access to this VM".into()));
        }
    }
    Ok(None)
}

fn pending_task_expired_reason(max_age_hours: u64) -> String {
    format!("pending task exceeded max age of {max_age_hours} hours")
}

/// Atomically hand the oldest PENDING task for this VM to the worker, using
/// the default pending expiry.
pub async fn claim_next_task(pool: &PgPool, vm_id: Uuid) -> Result<ClaimResult, DbError> {
    claim_next_task_with_max_age(
        pool,
        vm_id,
        crate::config::DEFAULT_PENDING_TASK_MAX_AGE_HOURS,
    )
    .await
}

/// Atomically hand the oldest PENDING task for this VM to the worker:
/// `SELECT ... FOR UPDATE SKIP LOCKED` + status → dispatched (parity with
/// `tasks_service.claim_next_task`). Lock the VM row first (same order as
/// revocation), then re-authorize each candidate task; refused tasks are
/// cancelled and the next one is considered in the same transaction.
/// Pending tasks older than `max_age_hours` are cancelled; `0` disables expiry.
pub async fn claim_next_task_with_max_age(
    pool: &PgPool,
    vm_id: Uuid,
    max_age_hours: u64,
) -> Result<ClaimResult, DbError> {
    let mut tx = pool.begin().await?;
    let vm_row: Option<(VMState, ExecMode, bool)> =
        sqlx::query_as("SELECT state, exec_mode, browser_enabled FROM vms WHERE id = $1 FOR SHARE")
            .bind(vm_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((state, exec_mode, browser_enabled)) = vm_row else {
        tx.commit().await?;
        return Ok(ClaimResult::default());
    };
    if !matches!(state, VMState::Active | VMState::Offline) {
        tx.commit().await?;
        return Ok(ClaimResult::default());
    }

    let mut cancelled = Vec::new();
    loop {
        let row = sqlx::query_as::<_, Task>(&format!(
            "SELECT {COLUMNS} FROM tasks \
             WHERE vm_id = $1 AND status = 'pending'::task_status \
             ORDER BY created_at ASC LIMIT 1 \
             FOR UPDATE SKIP LOCKED"
        ))
        .bind(vm_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(task) = row else {
            tx.commit().await?;
            return Ok(ClaimResult {
                task: None,
                cancelled,
                more: false,
            });
        };
        let now = Utc::now();
        let too_old = max_age_hours > 0
            && now.signed_duration_since(task.created_at)
                > chrono::Duration::hours(max_age_hours as i64);
        let reason = if too_old {
            Some(pending_task_expired_reason(max_age_hours))
        } else {
            task_still_authorized(&mut tx, vm_id, exec_mode, browser_enabled, &task).await?
        };
        if let Some(reason) = reason {
            let error = format!("cancelled: {reason}");
            sqlx::query(
                "UPDATE tasks SET status = 'cancelled'::task_status, finished_at = $2, \
                 updated_at = $2, error = $3 WHERE id = $1",
            )
            .bind(task.id)
            .bind(now)
            .bind(&error)
            .execute(&mut *tx)
            .await?;
            cancelled.push(CancelledTask {
                id: task.id,
                reason,
            });
            if cancelled.len() >= MAX_CLAIM_CANCELLATIONS {
                tx.commit().await?;
                return Ok(ClaimResult {
                    task: None,
                    cancelled,
                    more: true,
                });
            }
            continue;
        }
        let task = sqlx::query_as::<_, Task>(&format!(
            "UPDATE tasks SET status = 'dispatched'::task_status, dispatched_at = $2, \
             updated_at = $2 WHERE id = $1 RETURNING {COLUMNS}"
        ))
        .bind(task.id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(ClaimResult {
            task: Some(task),
            cancelled,
            more: false,
        });
    }
}

/// Truncate an output field to `limit` bytes (UTF-8 boundary safe), mirroring
/// `tasks_service._truncate`.
pub fn truncate_output(text: Option<&str>, limit: usize) -> Option<String> {
    let text = text?;
    let encoded = text.as_bytes();
    if encoded.len() <= limit {
        return Some(text.to_string());
    }
    let mut cut = limit;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    Some(format!("{}\n[...truncated...]", &text[..cut]))
}

/// Record a worker result. Idempotent: duplicate results for an already
/// terminal task are ignored and the row returned unchanged with
/// `changed = false`. Returns `None` when the task doesn't exist or belongs to
/// another VM (parity with `tasks_service.submit_result`).
pub async fn submit_result(
    pool: &PgPool,
    res: SubmitResult,
) -> Result<Option<SubmitOutcome>, DbError> {
    submit_result_for_attempt(pool, res, None).await
}

/// Record a worker result for a specific attempt (the task's retry counter).
/// A result whose attempt is not the one in progress is ignored like a
/// duplicate result, so a late answer cannot finish a newer attempt.
pub async fn submit_result_for_attempt(
    pool: &PgPool,
    res: SubmitResult,
    attempt: Option<i32>,
) -> Result<Option<SubmitOutcome>, DbError> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query_as::<_, Task>(&format!(
        "SELECT {COLUMNS} FROM tasks WHERE id = $1 AND vm_id = $2 FOR UPDATE"
    ))
    .bind(res.task_id)
    .bind(res.vm_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(task) = row else {
        tx.commit().await?;
        return Ok(None);
    };
    if task.status.is_terminal() {
        tx.commit().await?;
        return Ok(Some(SubmitOutcome {
            task,
            changed: false,
        }));
    }
    if let Some(attempt) = attempt {
        if !matches!(task.status, TaskStatus::Dispatched | TaskStatus::Running)
            || attempt != task.retries
        {
            tx.commit().await?;
            return Ok(Some(SubmitOutcome {
                task,
                changed: false,
            }));
        }
    }
    let cap = res.output_cap_bytes;
    let stdout = truncate_output(res.stdout.as_deref(), cap);
    let stderr = truncate_output(res.stderr.as_deref(), cap);
    let error = truncate_output(res.error.as_deref(), cap);
    let now = Utc::now();
    let task = sqlx::query_as::<_, Task>(&format!(
        "UPDATE tasks SET status = $2, exit_code = $3, stdout = $4, stderr = $5, error = $6, \
         started_at = COALESCE(started_at, dispatched_at), finished_at = $7, updated_at = $7 \
         WHERE id = $1 RETURNING {COLUMNS}"
    ))
    .bind(res.task_id)
    .bind(res.status)
    .bind(res.exit_code)
    .bind(stdout)
    .bind(stderr)
    .bind(error)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(SubmitOutcome {
        task,
        changed: true,
    }))
}

/// Wait until the task reaches a terminal state or `timeout` elapses.
///
/// The Python hub wakes waiters via in-process events (`task_events`); across
/// processes that fan-out layer isn't available to the data layer, so this
/// helper polls. Returns the task as last observed, or `None` if it doesn't
/// exist.
pub async fn wait_for_terminal(
    pool: &PgPool,
    task_id: Uuid,
    timeout: Duration,
) -> Result<Option<Task>, DbError> {
    let poll = Duration::from_millis(250).min(timeout.max(Duration::from_millis(1)));
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let task = get_by_id(pool, task_id).await?;
        match task {
            None => return Ok(None),
            Some(t) if t.status.is_terminal() => return Ok(Some(t)),
            Some(_) => {}
        }
        if tokio::time::Instant::now() + poll > deadline {
            return get_by_id(pool, task_id).await;
        }
        tokio::time::sleep(poll).await;
    }
}

/// After an automatic update fails or times out toward a given target version,
/// wait this long before queueing another automatic task for the same version.
pub const AUTO_UPDATE_RETRY_BACKOFF_SECONDS: i64 = 6 * 60 * 60;

/// True if an automatic update for this VM toward the same target version
/// failed or timed out within the backoff window.
pub async fn has_recent_failed_auto_update(
    pool: &PgPool,
    vm_id: Uuid,
    target_version: &str,
) -> Result<bool, DbError> {
    let (found,): (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM tasks \
         WHERE vm_id = $1 AND type = 'update'::task_type \
           AND created_by = 'auto-update' \
           AND status IN ('failed'::task_status, 'timeout'::task_status) \
           AND payload->>'target_version' = $2 \
           AND COALESCE(finished_at, updated_at) > now() - make_interval(secs => $3))",
    )
    .bind(vm_id)
    .bind(target_version)
    .bind(AUTO_UPDATE_RETRY_BACKOFF_SECONDS as f64)
    .fetch_one(pool)
    .await?;
    Ok(found)
}

/// True if an update task for this VM is still pending/dispatched/running.
pub async fn has_inflight_update(pool: &PgPool, vm_id: Uuid) -> Result<bool, DbError> {
    let (found,): (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM tasks \
         WHERE vm_id = $1 AND type = 'update'::task_type \
           AND status IN ('pending', 'dispatched', 'running'))",
    )
    .bind(vm_id)
    .fetch_one(pool)
    .await?;
    Ok(found)
}

fn sweep_payload_timeout(payload: &serde_json::Value) -> f64 {
    match payload.get("timeout").and_then(serde_json::Value::as_f64) {
        Some(v) if v > 0.0 && v.is_finite() => v.clamp(1.0, 86_400.0),
        _ => 60.0,
    }
}

fn sweep_is_custom_action(payload: &serde_json::Value) -> bool {
    payload.get("commands").is_some()
}

fn sweep_is_idempotent(
    task_type: TaskType,
    action_name: Option<&str>,
    payload: &serde_json::Value,
) -> bool {
    if task_type != TaskType::Action || sweep_is_custom_action(payload) {
        return false;
    }
    let name = action_name.or_else(|| payload.get("action").and_then(|v| v.as_str()));
    matches!(
        name,
        Some("status" | "metrics" | "list_upgradable_packages")
    )
}

/// Expected worst-case run time used to decide when a dispatched task is lost.
fn sweep_expected_seconds(
    task_type: TaskType,
    action_name: Option<&str>,
    payload: &serde_json::Value,
) -> f64 {
    let timeout = sweep_payload_timeout(payload);
    if matches!(task_type, TaskType::Update | TaskType::BrowserInstall) {
        return timeout.max(900.0);
    }
    let attempts = if sweep_is_idempotent(task_type, action_name, payload) {
        3.0
    } else {
        1.0
    };
    let commands = if task_type == TaskType::Action && sweep_is_custom_action(payload) {
        payload
            .get("commands")
            .and_then(serde_json::Value::as_array)
            .map(|c| c.len().max(1) as f64)
            .unwrap_or(1.0)
    } else {
        1.0
    };
    timeout * attempts * commands
}

#[derive(Debug, Clone)]
struct SweepTask {
    id: Uuid,
    vm_id: Uuid,
    task_type: TaskType,
    action_name: Option<String>,
    payload: serde_json::Value,
    dispatched_at: Option<DateTime<Utc>>,
    retries: i32,
}

enum SweepTransition {
    DeadLettered,
    Requeued(Uuid),
    Failed,
}

type SweepRow = (
    Uuid,
    Uuid,
    TaskType,
    Option<String>,
    serde_json::Value,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    i32,
);

async fn sweep_due_task(
    pool: &PgPool,
    cfg: &SweepConfig,
    now: DateTime<Utc>,
    task: &SweepTask,
) -> Result<Option<SweepTransition>, DbError> {
    let mut tx = pool.begin().await?;
    // Same lock order as revoke and claim: vms first, then tasks.
    let vm_row: Option<(VMState,)> =
        sqlx::query_as("SELECT state FROM vms WHERE id = $1 FOR SHARE")
            .bind(task.vm_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((vm_state,)) = vm_row else {
        tx.commit().await?;
        return Ok(None);
    };
    let row: Option<(TaskStatus, Option<DateTime<Utc>>, i32)> = sqlx::query_as(
        "SELECT status, dispatched_at, retries FROM tasks WHERE id = $1 FOR UPDATE SKIP LOCKED",
    )
    .bind(task.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((status, dispatched_at, retries)) = row else {
        tx.commit().await?;
        return Ok(None);
    };
    if !matches!(status, TaskStatus::Dispatched | TaskStatus::Running)
        || dispatched_at != task.dispatched_at
        || retries != task.retries
    {
        tx.commit().await?;
        return Ok(None);
    }
    let retryable = sweep_is_idempotent(task.task_type, task.action_name.as_deref(), &task.payload)
        && matches!(vm_state, VMState::Active | VMState::Offline);
    let transition = if retryable {
        let new_retries = retries + 1;
        if new_retries > cfg.dead_letter_retries {
            sqlx::query(
                "UPDATE tasks SET retries = $2, status = 'dead_letter'::task_status, \
                 finished_at = $3, error = 'exceeded retry budget (dead-lettered)', \
                 updated_at = $3 WHERE id = $1",
            )
            .bind(task.id)
            .bind(new_retries)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            SweepTransition::DeadLettered
        } else {
            sqlx::query(
                "UPDATE tasks SET retries = $2, status = 'pending'::task_status, \
                 dispatched_at = NULL, updated_at = $3 WHERE id = $1",
            )
            .bind(task.id)
            .bind(new_retries)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            SweepTransition::Requeued(task.vm_id)
        }
    } else {
        sqlx::query(
            "UPDATE tasks SET status = 'failed'::task_status, finished_at = $2, \
             error = 'worker lost, not retried', updated_at = $2 WHERE id = $1",
        )
        .bind(task.id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        SweepTransition::Failed
    };
    tx.commit().await?;
    Ok(Some(transition))
}

/// Re-queue (or dead-letter) idempotent tasks that were dispatched but never
/// completed; any other lost task fails instead of running a second time.
pub async fn sweep_timeouts(pool: &PgPool, cfg: SweepConfig) -> Result<SweepResult, DbError> {
    let now = Utc::now();
    // Read without locks; each late task is then transitioned in its own
    // short transaction so submit_result is not blocked during the sweep.
    let rows: Vec<SweepRow> = sqlx::query_as(
        "SELECT id, vm_id, type, action_name, payload, created_at, dispatched_at, retries \
         FROM tasks \
         WHERE status IN ('dispatched'::task_status, 'running'::task_status) \
           AND COALESCE(dispatched_at, created_at) + make_interval(secs => $1) <= now()",
    )
    .bind(cfg.grace_seconds as f64)
    .fetch_all(pool)
    .await?;

    let mut out = SweepResult::default();
    for (id, vm_id, task_type, action_name, payload, created_at, dispatched_at, retries) in rows {
        let expected = sweep_expected_seconds(task_type, action_name.as_deref(), &payload);
        let delay = (cfg.grace_seconds as f64).max(expected + 60.0);
        let reference = dispatched_at.unwrap_or(created_at);
        let elapsed = now.signed_duration_since(reference).num_milliseconds() as f64 / 1000.0;
        if elapsed < delay {
            continue;
        }
        let task = SweepTask {
            id,
            vm_id,
            task_type,
            action_name,
            payload,
            dispatched_at,
            retries,
        };
        match sweep_due_task(pool, &cfg, now, &task).await {
            Ok(Some(SweepTransition::DeadLettered)) => {
                out.swept += 1;
                out.dead_lettered.push(id);
            }
            Ok(Some(SweepTransition::Requeued(vm_id))) => {
                out.swept += 1;
                out.requeued_vm_ids.push(vm_id);
            }
            Ok(Some(SweepTransition::Failed)) => {
                out.swept += 1;
                out.failed.push(id);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(task_id = %id, error = %e, "sweep_timeouts: task sweep failed");
            }
        }
    }
    Ok(out)
}

/// A pending task cancelled because it waited longer than the configured age.
#[derive(Debug, Clone)]
pub struct ExpiredPendingTask {
    pub id: Uuid,
    pub vm_id: Uuid,
    pub reason: String,
}

/// Cancel pending tasks older than `max_age_hours` and record one
/// `task_cancelled` audit entry each in the same transaction. `0` disables it.
pub async fn sweep_pending_tasks(
    pool: &PgPool,
    max_age_hours: u64,
) -> Result<Vec<ExpiredPendingTask>, DbError> {
    if max_age_hours == 0 {
        return Ok(Vec::new());
    }
    let now = Utc::now();
    let cutoff = now - chrono::Duration::hours(max_age_hours as i64);
    let reason = pending_task_expired_reason(max_age_hours);
    let error = format!("cancelled: {reason}");
    let mut tx = pool.begin().await?;
    // Lock order: tasks first, then the audit advisory lock (taken last).
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE tasks SET status = 'cancelled'::task_status, finished_at = $2, \
         updated_at = $2, error = $3 \
         WHERE status = 'pending'::task_status AND created_at < $1 \
         RETURNING id, vm_id",
    )
    .bind(cutoff)
    .bind(now)
    .bind(&error)
    .fetch_all(&mut *tx)
    .await?;

    let mut expired = Vec::with_capacity(rows.len());
    for (id, vm_id) in rows {
        let mut entry =
            crate::models::audit::AuditNew::new(ActorType::System, "system", "task_cancelled");
        entry.vm_id = Some(vm_id);
        entry.detail = serde_json::json!({
            "task_id": id.to_string(),
            "reason": reason,
        });
        crate::models::audit::append_chained_on(&mut tx, entry).await?;
        expired.push(ExpiredPendingTask {
            id,
            vm_id,
            reason: reason.clone(),
        });
    }
    tx.commit().await?;
    if !expired.is_empty() {
        crate::services::audit_anchor::notify_if_sensitive("task_cancelled");
    }
    Ok(expired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_output_matches_python() {
        assert_eq!(truncate_output(None, 10), None);
        assert_eq!(truncate_output(Some("abc"), 10), Some("abc".into()));
        assert_eq!(truncate_output(Some("abcdef"), 6), Some("abcdef".into()));
        assert_eq!(
            truncate_output(Some("abcdef"), 4),
            Some("abcd\n[...truncated...]".into())
        );
        // Multi-byte safety: never split a UTF-8 code point.
        let s = "ééé";
        let out = truncate_output(Some(s), 2).unwrap();
        assert!(out.starts_with('é'));
        assert!(out.ends_with("\n[...truncated...]"));
    }

    #[test]
    fn action_payload_shape_matches_python() {
        let payload = serde_json::json!({
            "action": "reboot",
            "params": {"delay": "5"},
            "timeout": 60,
        });
        assert_eq!(payload["action"], "reboot");
        assert_eq!(payload["timeout"], 60);
        assert_eq!(payload["params"]["delay"], "5");
    }

    #[test]
    fn update_payload_merges_urls() {
        let mut payload = serde_json::Map::new();
        payload.insert("target_version".into(), serde_json::json!("v1.4.0"));
        let urls = serde_json::json!({"download_url": "https://github.com/x"});
        payload.extend(urls.as_object().unwrap().clone());
        let v = serde_json::Value::Object(payload);
        assert_eq!(v["target_version"], "v1.4.0");
        assert_eq!(v["download_url"], "https://github.com/x");
    }

    #[test]
    fn task_json_uses_type_key() {
        let t = Task {
            id: Uuid::nil(),
            vm_id: Uuid::nil(),
            task_type: TaskType::Command,
            action_name: None,
            payload: serde_json::json!({"command": "ls"}),
            status: TaskStatus::Pending,
            stdout: None,
            stderr: None,
            exit_code: None,
            error: None,
            retries: 0,
            created_by: "user:alice".into(),
            idempotency_key: None,
            dispatched_at: None,
            started_at: None,
            finished_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            output_deleted: false,
        };
        let v = serde_json::to_value(&t).unwrap();
        assert_eq!(v["type"], "command");
        assert_eq!(v["status"], "pending");
        assert!(v.get("task_type").is_none());
    }

    // ---- browser steps validation -------------------------------------------

    fn steps(v: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "steps": v, "timeout": 120 })
    }

    #[test]
    fn browser_steps_accept_the_documented_actions() {
        let payload = steps(serde_json::json!([
            { "action": "navigate", "url": "https://example.com" },
            { "action": "click", "selector": "#button" },
            { "action": "type", "selector": "#input", "text": "hello" },
            { "action": "eval", "js": "document.title" },
            { "action": "screenshot", "format": "jpeg", "quality": 80 },
            { "action": "get_text" },
            { "action": "get_html" },
            { "action": "wait_for", "selector": "#result", "timeout_ms": 5000 },
        ]));
        let count = validate_browser_steps(&payload["steps"]).unwrap();
        assert_eq!(count, 8);
    }

    #[test]
    fn browser_steps_must_be_a_non_empty_array() {
        let err = validate_browser_steps(&serde_json::json!({})).unwrap_err();
        assert_eq!(err, "steps must be a JSON array");
        let err = validate_browser_steps(&serde_json::json!([])).unwrap_err();
        assert_eq!(err, "steps must contain at least one step");
    }

    #[test]
    fn browser_steps_are_capped_at_50() {
        let many: Vec<_> = (0..51)
            .map(|i| serde_json::json!({ "action": "get_text", "i": i }))
            .collect();
        let err = validate_browser_steps(&serde_json::Value::Array(many)).unwrap_err();
        assert_eq!(err, "steps must have at most 50 items");
        // Exactly 50 is fine.
        let fifty: Vec<_> = (0..50)
            .map(|i| serde_json::json!({ "action": "get_text", "i": i }))
            .collect();
        assert_eq!(
            validate_browser_steps(&serde_json::Value::Array(fifty)).unwrap(),
            50
        );
    }

    #[test]
    fn browser_steps_require_an_action_string() {
        let err = validate_browser_steps(&serde_json::json!([{ "url": "https://x" }])).unwrap_err();
        assert_eq!(err, "step 1 has no action");
        let err = validate_browser_steps(&serde_json::json!([{ "action": "" }])).unwrap_err();
        assert_eq!(err, "step 1 has no action");
        let err = validate_browser_steps(&serde_json::json!([{ "action": 1 }])).unwrap_err();
        assert_eq!(err, "step 1 has no action");
        let err = validate_browser_steps(&serde_json::json!(["get_text"])).unwrap_err();
        assert_eq!(err, "step 1 must be a JSON object");
    }

    #[test]
    fn browser_steps_reject_an_unknown_action() {
        // A step the worker cannot execute is refused at the API boundary
        // (400) instead of being queued and failing on the worker.
        let err =
            validate_browser_steps(&serde_json::json!([{ "action": "naviguer" }])).unwrap_err();
        assert!(
            err.starts_with("step 1: unknown action \"naviguer\""),
            "{err}"
        );
        let err = validate_browser_steps(&serde_json::json!([{ "action": "exec" }])).unwrap_err();
        assert!(err.starts_with("step 1: unknown action \"exec\""), "{err}");
        // The error names the accepted actions.
        assert!(
            err.contains("navigate") && err.contains("set_cookies"),
            "{err}"
        );
    }

    #[test]
    fn browser_steps_accept_every_known_action() {
        let all = serde_json::json!([
            { "action": "navigate", "url": "https://example.com" },
            { "action": "click", "selector": "#b" },
            { "action": "type", "selector": "#i", "text": "hello" },
            { "action": "press_key", "key": "enter" },
            { "action": "hover", "selector": "p" },
            { "action": "scroll", "to": "bottom" },
            { "action": "eval", "js": "1+1" },
            { "action": "set_viewport", "width": 1280, "height": 800 },
            { "action": "screenshot", "format": "jpeg" },
            { "action": "pdf" },
            { "action": "get_text" },
            { "action": "get_html" },
            { "action": "title" },
            { "action": "wait_for", "selector": "#r" },
            { "action": "wait_for_text", "text": "done" },
            { "action": "get_cookies" },
            { "action": "set_cookies", "cookies": [
                { "name": "a", "value": "1", "url": "https://example.com" }
            ]},
        ]);
        assert_eq!(validate_browser_steps(&all).unwrap(), 17);
        assert_eq!(BROWSER_ACTIONS.len(), 17);
    }

    #[test]
    fn browser_step_cases_are_shared_with_worker() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("browser_steps_cases.json")).expect("cases");
        for case in cases {
            let name = case["name"].as_str().expect("case name");
            let valid = case["valid"].as_bool().expect("case expectation");
            let result = validate_browser_steps(&case["steps"]);
            assert_eq!(result.is_ok(), valid, "{name}: {result:?}");
        }
        // The selector cap counts characters, not UTF-8 bytes.
        let selector = "é".repeat(MAX_BROWSER_SELECTOR_CHARS);
        assert!(validate_browser_steps(
            &serde_json::json!([{ "action": "click", "selector": selector }])
        )
        .is_ok());
    }

    #[test]
    fn browser_steps_require_each_action_s_own_fields() {
        let cases = [
            (
                serde_json::json!([{ "action": "navigate" }]),
                "navigate url must be http(s)://",
            ),
            (
                serde_json::json!([{ "action": "click" }]),
                "click requires selector",
            ),
            (
                serde_json::json!([{ "action": "hover" }]),
                "hover requires selector",
            ),
            (
                serde_json::json!([{ "action": "wait_for" }]),
                "wait_for requires selector",
            ),
            (
                serde_json::json!([{ "action": "type", "selector": "#i" }]),
                "type requires text",
            ),
            (
                serde_json::json!([{ "action": "type", "text": "x" }]),
                "type requires selector",
            ),
            (
                serde_json::json!([{ "action": "eval" }]),
                "eval requires js",
            ),
            (
                serde_json::json!([{ "action": "press_key" }]),
                "press_key requires key",
            ),
            (
                serde_json::json!([{ "action": "wait_for_text" }]),
                "wait_for_text requires text",
            ),
            (
                serde_json::json!([{ "action": "set_cookies" }]),
                "set_cookies requires a cookies array",
            ),
            (
                serde_json::json!([{ "action": "scroll" }]),
                "scroll takes either selector or to",
            ),
            (
                serde_json::json!([{ "action": "scroll", "selector": "p", "to": "bottom" }]),
                "scroll takes either selector or to",
            ),
            (
                serde_json::json!([{ "action": "scroll", "to": "middle" }]),
                "scroll takes either selector or to",
            ),
            (
                serde_json::json!([{ "action": "set_viewport", "width": 10, "height": 800 }]),
                "set_viewport requires width and height",
            ),
        ];
        for (payload, expected) in cases {
            let err = validate_browser_steps(&payload).unwrap_err();
            assert!(err.contains(expected), "expected {expected:?} in {err:?}");
        }
    }

    #[test]
    fn browser_steps_cap_their_parameters() {
        let long_selector = "a".repeat(MAX_BROWSER_SELECTOR_CHARS + 1);
        let err = validate_browser_steps(
            &serde_json::json!([{ "action": "click", "selector": long_selector }]),
        )
        .unwrap_err();
        assert!(err.contains("selector exceeds"), "{err}");

        let long_text = "a".repeat(MAX_BROWSER_TEXT_BYTES + 1);
        let err = validate_browser_steps(
            &serde_json::json!([{ "action": "type", "selector": "#i", "text": long_text }]),
        )
        .unwrap_err();
        assert!(err.contains("text exceeds"), "{err}");

        let long_js = "a".repeat(MAX_BROWSER_JS_BYTES + 1);
        let err = validate_browser_steps(&serde_json::json!([{ "action": "eval", "js": long_js }]))
            .unwrap_err();
        assert!(err.contains("js exceeds"), "{err}");

        let long_wait = "a".repeat(MAX_BROWSER_WAIT_TEXT_CHARS + 1);
        let err = validate_browser_steps(
            &serde_json::json!([{ "action": "wait_for_text", "text": long_wait }]),
        )
        .unwrap_err();
        assert!(err.contains("text exceeds"), "{err}");

        let err = validate_browser_steps(&serde_json::json!([
            { "action": "press_key", "key": "not-a-key" }
        ]))
        .unwrap_err();
        assert!(err.contains("press_key key must be"), "{err}");

        let err = validate_browser_steps(&serde_json::json!([
            { "action": "set_cookies", "cookies": [{ "name": "a", "value": "1", "url": "file:///etc/passwd" }] }
        ]))
        .unwrap_err();
        assert!(err.contains("url must be http(s)://"), "{err}");
    }

    #[test]
    fn browser_navigate_urls_must_be_http() {
        for url in [
            "https://example.com",
            "http://example.com/a?b=c#d",
            "https://user@example.com/", // printable ASCII only
        ] {
            let payload = serde_json::json!([{ "action": "navigate", "url": url }]);
            assert!(
                validate_browser_steps(&payload).is_ok(),
                "{url} must be accepted"
            );
        }
        for url in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>x</script>",
            "ftp://example.com",
            "HTTP://example.com", // scheme must be lowercase (regex is case-sensitive)
            "https://",           // no host
            "https://exa mple.com",
            "https://example.com/\u{0000}",
        ] {
            let payload = serde_json::json!([{ "action": "navigate", "url": url }]);
            let err = validate_browser_steps(&payload).unwrap_err();
            assert!(err.contains("http(s)://"), "{url} must be refused: {err}");
        }
    }

    #[test]
    fn browser_navigate_urls_are_length_capped() {
        let long = format!("https://example.com/{}", "a".repeat(2048));
        let payload = serde_json::json!([{ "action": "navigate", "url": long }]);
        let err = validate_browser_steps(&payload).unwrap_err();
        assert!(err.contains("2048"), "{err}");
    }

    #[test]
    fn browser_payload_is_capped_at_64_kib() {
        // The hub now validates the step fields too (the canonical gate), so
        // an oversized script is refused by the *validation*; the payload cap
        // is a second, independent bound. This fixture keeps every step
        // legal (a 2 KiB text is under the 10 KiB per-step cap) but makes the
        // serialized payload exceed 64 KiB.
        let big_text = "x".repeat(2_000);
        let many: Vec<_> = (0..50)
            .map(|_| serde_json::json!({ "action": "type", "selector": "#i", "text": big_text }))
            .collect();
        let payload = steps(serde_json::json!(many));
        assert!(
            payload.to_string().len() > MAX_BROWSER_PAYLOAD_BYTES,
            "fixture must actually exceed the cap"
        );
        // The steps themselves are legal — the size bound is the payload cap,
        // enforced by the route's body-size guard.
        assert!(validate_browser_steps(&payload["steps"]).is_ok());
    }

    #[test]
    fn browser_steps_cap_an_oversized_script() {
        // The per-script bound lives in the hub too now (same 64 KiB as the
        // payload cap), so a runaway script never reaches the queue.
        let big = "x".repeat(MAX_BROWSER_JS_BYTES + 1);
        let err = validate_browser_steps(&serde_json::json!([{ "action": "eval", "js": big }]))
            .unwrap_err();
        assert!(err.contains("js exceeds 64 KiB"), "{err}");
    }

    // ---- browser_install payloads ----------------------------------------

    #[test]
    fn engine_versions_must_be_path_safe_tags() {
        for ok in ["v0.2.4", "v1.0.0", "v0.3.0-rc1", "v10.20.30"] {
            assert!(engine_version_allowed(ok), "{ok} must be accepted");
        }
        for bad in [
            "",                                // empty
            "0.2.4",                           // no v prefix
            "v",                               // v alone
            "v0.2.4/evil",                     // path separator
            "v..",                             // dot-dot
            "v../..",                          // traversal
            "v.0.2",                           // leading dot
            "v0.2.4 extra",                    // space
            "v0.2.4\n",                        // control character
            &format!("v{}.1", "0".repeat(40)), // over-long
        ] {
            assert!(!engine_version_allowed(bad), "{bad:?} must be refused");
        }
    }

    #[tokio::test]
    async fn browser_install_rejects_bad_pins() {
        let url = std::env::var("HUGINN_TEST_DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://invalid".into());
        let Ok(pool) = crate::db::connect(&url, 1).await else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let new = |version: &str, sha256: serde_json::Value| BrowserInstallTaskNew {
            vm_id: Uuid::new_v4(),
            version: version.into(),
            sha256,
            created_by: "system".into(),
        };
        // A traversal-ish version is refused before any DB access.
        let err = create_browser_install_task(
            &pool,
            new(
                "v0.2.4/../../evil",
                serde_json::json!({"amd64": "a".repeat(64)}),
            ),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("engine version"), "{err}");
        // A valid version with a non-map SHA payload is refused.
        let err = create_browser_install_task(&pool, new("v0.2.4", serde_json::json!("deadbeef")))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("sha256 must be a map"), "{err}");
        // A short digest is refused.
        let err =
            create_browser_install_task(&pool, new("v0.2.4", serde_json::json!({"amd64": "abc"})))
                .await
                .unwrap_err();
        assert!(err.to_string().contains("64 hex"), "{err}");
    }

    #[tokio::test]
    async fn expired_pending_tasks_are_swept_and_refused_at_claim() {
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

        let make_vm = |name: &str| {
            let pool = pool.clone();
            let name = name.to_owned();
            async move {
                let vm = crate::models::vm::create(
                    &pool,
                    crate::models::vm::VmNew::new(name, crate::models::enums::WorkerArch::Amd64),
                )
                .await
                .unwrap();
                crate::models::vm::approve(&pool, vm.id, None)
                    .await
                    .unwrap()
                    .unwrap()
            }
        };
        let vm = make_vm("vm-pending-expiry").await;
        let make_task = |vm_id: Uuid, old: bool| {
            let pool = pool.clone();
            async move {
                let task = create_action_task(
                    &pool,
                    ActionTaskNew {
                        vm_id,
                        action_name: "status".into(),
                        params: serde_json::json!({}),
                        timeout_seconds: 60,
                        created_by: "system".into(),
                        idempotency_key: None,
                    },
                )
                .await
                .unwrap();
                if old {
                    sqlx::query(
                        "UPDATE tasks SET created_at = now() - interval '48 hours' WHERE id = $1",
                    )
                    .bind(task.id)
                    .execute(&pool)
                    .await
                    .unwrap();
                }
                task
            }
        };

        let old = make_task(vm.id, true).await;
        let recent = make_task(vm.id, false).await;
        let expired = sweep_pending_tasks(&pool, 24).await.unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, old.id);
        assert!(!expired[0].reason.is_empty());
        let (old_status, old_error): (TaskStatus, Option<String>) =
            sqlx::query_as("SELECT status, error FROM tasks WHERE id = $1")
                .bind(old.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(old_status, TaskStatus::Cancelled);
        assert!(old_error
            .as_deref()
            .is_some_and(|e| e.starts_with("cancelled: ")));
        let (recent_status,): (TaskStatus,) =
            sqlx::query_as("SELECT status FROM tasks WHERE id = $1")
                .bind(recent.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(recent_status, TaskStatus::Pending);
        let (audit_count, audit_task, audit_reason): (i64, String, String) = sqlx::query_as(
            "SELECT count(*), min(detail->>'task_id'), min(detail->>'reason') \
             FROM audit_log WHERE event_type = 'task_cancelled'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 1);
        assert_eq!(audit_task, old.id.to_string());
        assert!(!audit_reason.is_empty());

        // Claim refuses a too-old task even before the sweeper has run.
        let old_claim = make_task(vm.id, true).await;
        let claimed = claim_next_task_with_max_age(&pool, vm.id, 24)
            .await
            .unwrap();
        assert_eq!(claimed.cancelled.len(), 1);
        assert_eq!(claimed.cancelled[0].id, old_claim.id);
        assert_eq!(claimed.task.map(|t| t.id), Some(recent.id));

        // 0 disables both the sweeper and the claim expiry.
        let other_vm = make_vm("vm-pending-disabled").await;
        let kept = make_task(other_vm.id, true).await;
        assert!(sweep_pending_tasks(&pool, 0).await.unwrap().is_empty());
        let still = get_by_id(&pool, kept.id).await.unwrap().unwrap();
        assert_eq!(still.status, TaskStatus::Pending);
        let claimed = claim_next_task_with_max_age(&pool, other_vm.id, 0)
            .await
            .unwrap();
        assert!(claimed.cancelled.is_empty());
        assert_eq!(claimed.task.map(|t| t.id), Some(kept.id));
    }
}
