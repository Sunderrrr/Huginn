//! Out-of-database audit anchors (C13).
//!
//! The hub prints one plain line on stdout at startup, every 15 minutes, and
//! shortly after sensitive audit events:
//! `huginn-audit-anchor v=1 rows=<n> last_id=<id> head=<hash> at=<RFC3339>`.
//! Anchors live outside PostgreSQL, so an attacker who rewrites the audit
//! chain *and* `audit_chain_head` in the database cannot rewrite the anchors
//! already shipped elsewhere. `huginn-hub audit check-anchors <file>` compares
//! each anchor against the database and also verifies the chain.

use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::PgPool;
use tokio::sync::broadcast;

use crate::db::DbError;
use crate::models::audit::{self, GENESIS_HASH};

pub const ANCHOR_MARKER: &str = "huginn-audit-anchor";

/// The exact event types that trigger an out-of-band anchor shortly after
/// they are committed. Kept in one function so tests can verify every name is
/// actually written to the audit log.
pub fn sensitive_event_types() -> &'static [&'static str] {
    &[
        // Execution-mode changes.
        "toggle_unrestricted",
        // Browser automation.
        "toggle_browser",
        "browser_task",
        "browser_install_task",
        "browser_engine_approved",
        // Settings.
        "settings_update",
        // Users, roles and credentials.
        "user_created",
        "user_updated",
        "user_deactivated",
        "user_vm_access_changed",
        "password_changed",
        "admin_mfa_reset",
        "totp_enroll_begin",
        "totp_enroll_complete",
        "totp_disabled",
        "passkey_added",
        "passkey_removed",
        "backup_codes_regenerated",
        // Tokens.
        "mcp_token_created",
        "mcp_token_updated",
        "mcp_token_profile",
        "mcp_token_revoked",
        "token_create",
        "token_revoke",
        // Enrollment and approval.
        "worker_enrolled",
        "approve",
        // Revocation.
        "revoke",
        "vm_deleted",
        // Backups (and their restore/deletion lifecycle in the hub).
        "backup_created",
        "backup_deleted",
        // Failed sign-ins.
        "login_failed",
        "mfa_verify_failed",
        "webauthn_login_failed",
    ]
}

/// Whether `event_type` is one of the sensitive audit events.
pub fn is_sensitive_event(event_type: &str) -> bool {
    sensitive_event_types().contains(&event_type)
}

/// Timing knobs for [`run_anchor_loop`]; tests inject short durations.
#[derive(Debug, Clone, Copy)]
pub struct AnchorTiming {
    pub period: Duration,
    pub min_gap: Duration,
}

impl Default for AnchorTiming {
    fn default() -> Self {
        Self {
            period: Duration::from_secs(15 * 60),
            min_gap: Duration::from_secs(5),
        }
    }
}

/// Snapshot values printed in an anchor line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorSnapshot {
    pub rows: i64,
    pub last_id: i64,
    pub head: String,
}

impl AnchorSnapshot {
    pub fn format_line(&self, at: DateTime<Utc>) -> String {
        format!(
            "{ANCHOR_MARKER} v=1 rows={} last_id={} head={} at={}",
            self.rows,
            self.last_id,
            self.head,
            at.to_rfc3339_opts(SecondsFormat::Secs, true)
        )
    }
}

/// A parsed anchor line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAnchor {
    pub rows: i64,
    pub last_id: i64,
    pub head: String,
    pub at: DateTime<Utc>,
}

/// Result of parsing one input line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorLineParse {
    NotAnchor,
    Malformed,
    Anchor(ParsedAnchor),
}

/// Parses one line, tolerating journald/syslog prefixes before the marker.
pub fn parse_anchor_line(line: &str) -> AnchorLineParse {
    let mut search_from = 0;
    let pos = loop {
        let Some(rel) = line[search_from..].find(ANCHOR_MARKER) else {
            return AnchorLineParse::NotAnchor;
        };
        let pos = search_from + rel;
        let after = &line[pos + ANCHOR_MARKER.len()..];
        let token_boundary = after.chars().next().is_none_or(char::is_whitespace);
        let before_boundary = pos == 0
            || line[..pos]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        if token_boundary && before_boundary {
            break pos;
        }
        search_from = pos + ANCHOR_MARKER.len();
    };
    let tail = line[pos..].trim();
    let mut tokens = tail.split_whitespace();
    if tokens.next() != Some(ANCHOR_MARKER) {
        return AnchorLineParse::Malformed;
    }

    let mut version: Option<&str> = None;
    let mut rows: Option<&str> = None;
    let mut last_id: Option<&str> = None;
    let mut head: Option<&str> = None;
    let mut at: Option<&str> = None;
    for token in tokens {
        let Some((key, value)) = token.split_once('=') else {
            return AnchorLineParse::Malformed;
        };
        let slot = match key {
            "v" => &mut version,
            "rows" => &mut rows,
            "last_id" => &mut last_id,
            "head" => &mut head,
            "at" => &mut at,
            _ => return AnchorLineParse::Malformed,
        };
        if slot.replace(value).is_some() {
            return AnchorLineParse::Malformed;
        }
    }

    if version != Some("1") {
        return AnchorLineParse::Malformed;
    }
    let parse_count = |value: Option<&str>| -> Option<i64> {
        value
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v >= 0)
    };
    let (Some(rows), Some(last_id), Some(head), Some(at)) =
        (parse_count(rows), parse_count(last_id), head, at)
    else {
        return AnchorLineParse::Malformed;
    };
    if head.len() != 64 || !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return AnchorLineParse::Malformed;
    }
    let Ok(at) = DateTime::parse_from_rfc3339(at) else {
        return AnchorLineParse::Malformed;
    };
    AnchorLineParse::Anchor(ParsedAnchor {
        rows,
        last_id,
        head: head.to_owned(),
        at: at.with_timezone(&Utc),
    })
}

/// One recognized anchor line (valid or malformed), in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorEntry {
    Anchor { line: String, parsed: ParsedAnchor },
    Malformed { line: String },
}

/// All anchor lines recognized in an input file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedAnchorFile {
    pub entries: Vec<AnchorEntry>,
    pub malformed: usize,
    pub anchors: usize,
}

/// Parses every line of `text`, ignoring non-anchor lines.
pub fn parse_anchor_lines(text: &str) -> ParsedAnchorFile {
    let mut file = ParsedAnchorFile::default();
    for line in text.lines() {
        match parse_anchor_line(line) {
            AnchorLineParse::NotAnchor => {}
            AnchorLineParse::Malformed => {
                file.malformed += 1;
                file.entries.push(AnchorEntry::Malformed {
                    line: line.to_owned(),
                });
            }
            AnchorLineParse::Anchor(parsed) => {
                file.anchors += 1;
                file.entries.push(AnchorEntry::Anchor {
                    line: line.to_owned(),
                    parsed,
                });
            }
        }
    }
    file
}

/// Result of comparing anchors and verifying the chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnchorCheckReport {
    pub anchors: usize,
    pub malformed: usize,
    pub first_bad: Option<String>,
    pub chain_error: Option<String>,
}

impl AnchorCheckReport {
    pub fn exit_code(&self) -> i32 {
        if self.malformed > 0 || self.first_bad.is_some() || self.chain_error.is_some() {
            1
        } else {
            0
        }
    }
}

/// Outcome of the `audit check-anchors` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckAnchorsOutcome {
    NoAnchors,
    Report(AnchorCheckReport),
}

impl CheckAnchorsOutcome {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::NoAnchors => 2,
            Self::Report(report) => report.exit_code(),
        }
    }
}

/// Reads an anchor file, or standard input for `-`.
pub fn read_anchor_source(path: &str) -> std::io::Result<String> {
    let bytes = if path == "-" {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes)?;
        bytes
    } else {
        std::fs::read(path)?
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Reads the current chain state in a consistent read-only snapshot. When
/// `audit_chain_head` is missing, falls back to the last `audit_log` row.
pub async fn read_anchor_snapshot(pool: &PgPool) -> Result<AnchorSnapshot, DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;

    let head: Option<(i64, i64, String)> =
        sqlx::query_as("SELECT row_count, last_id, last_hash FROM audit_chain_head WHERE id = 1")
            .fetch_optional(&mut *tx)
            .await?;
    let snapshot = if let Some((rows, last_id, head)) = head {
        AnchorSnapshot {
            rows,
            last_id,
            head,
        }
    } else {
        let (rows,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_log")
            .fetch_one(&mut *tx)
            .await?;
        let last: Option<(i64, String)> =
            sqlx::query_as("SELECT id, row_hash FROM audit_log ORDER BY id DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await?;
        match last {
            Some((last_id, head)) => AnchorSnapshot {
                rows,
                last_id,
                head,
            },
            None => AnchorSnapshot {
                rows: 0,
                last_id: 0,
                head: GENESIS_HASH.to_owned(),
            },
        }
    };
    tx.commit().await?;
    Ok(snapshot)
}

/// Writes one plain anchor line to stdout, bypassing the log formatter.
pub fn write_stdout_line(line: &str) {
    use std::io::Write;

    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = writeln!(lock, "{line}");
    let _ = lock.flush();
}

static SENSITIVE_SENDER: std::sync::OnceLock<broadcast::Sender<()>> = std::sync::OnceLock::new();

fn sensitive_sender() -> &'static broadcast::Sender<()> {
    SENSITIVE_SENDER.get_or_init(|| broadcast::channel(64).0)
}

/// Subscribes the anchor loop to sensitive-event notifications.
pub fn subscribe_sensitive_audit() -> broadcast::Receiver<()> {
    sensitive_sender().subscribe()
}

/// Called after a sensitive audit row is committed.
pub fn notify_if_sensitive(event_type: &str) {
    if is_sensitive_event(event_type) {
        let _ = sensitive_sender().send(());
    }
}

async fn emit_anchor<F, C>(pool: &PgPool, output: &mut F, clock: &C) -> bool
where
    F: FnMut(&str),
    C: Fn() -> DateTime<Utc>,
{
    match read_anchor_snapshot(pool).await {
        Ok(snapshot) => {
            let line = snapshot.format_line(clock());
            output(&line);
            true
        }
        Err(e) => {
            tracing::warn!("audit anchor failed: {e}");
            false
        }
    }
}

/// Runs the periodic/sensitive anchor loop forever.
pub async fn run_anchor_loop<F, C>(pool: PgPool, mut output: F, clock: C, timing: AnchorTiming)
where
    F: FnMut(&str) + Send,
    C: Fn() -> DateTime<Utc> + Send + Sync,
{
    let mut rx = subscribe_sensitive_audit();
    let mut pending = !emit_anchor(&pool, &mut output, &clock).await;
    let mut last_emit = tokio::time::Instant::now();
    let mut periodic_due = last_emit + timing.period;

    loop {
        let now = tokio::time::Instant::now();
        let min_due = last_emit + timing.min_gap;
        let min_ready = now >= min_due;
        let periodic_ready = periodic_due <= now;

        if min_ready && (periodic_ready || pending) {
            // Notifications queued before the snapshot are covered by it.
            while rx.try_recv().is_ok() {}
            let emitted = emit_anchor(&pool, &mut output, &clock).await;
            let emitted_at = tokio::time::Instant::now();
            last_emit = emitted_at;
            if emitted {
                if periodic_due <= emitted_at {
                    periodic_due = emitted_at + timing.period;
                }
                pending = false;
            } else {
                pending = true;
            }
            continue;
        }

        let mut next = periodic_due;
        if pending && min_due < next {
            next = min_due;
        }
        if next <= now {
            next = if min_due > now {
                min_due
            } else {
                now + Duration::from_millis(1)
            };
        }

        tokio::select! {
            _ = tokio::time::sleep_until(next) => {}
            res = rx.recv() => match res {
                Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => pending = true,
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    }
}

fn check_one_anchor(
    anchor: &ParsedAnchor,
    checks: &std::collections::HashMap<i64, (i64, Option<String>)>,
) -> Option<String> {
    if anchor.last_id == 0 {
        if anchor.rows != 0 {
            return Some(format!(
                "rows {} does not match the empty chain",
                anchor.rows
            ));
        }
        if anchor.head != GENESIS_HASH {
            return Some("head does not match an empty chain".to_owned());
        }
        return None;
    }

    let Some((count, row_hash)) = checks.get(&anchor.last_id) else {
        return Some(format!("last_id {} not found", anchor.last_id));
    };
    let Some(row_hash) = row_hash else {
        return Some(format!("last_id {} not found", anchor.last_id));
    };
    if row_hash != &anchor.head {
        return Some(format!(
            "head {} does not match row {} hash {row_hash}",
            anchor.head, anchor.last_id
        ));
    }
    if *count != anchor.rows {
        return Some(format!(
            "rows {} does not match {count} rows up to id {}",
            anchor.rows, anchor.last_id
        ));
    }
    None
}

/// Parses `text`, compares anchors against the database and verifies the chain.
pub async fn check_anchors_text(pool: &PgPool, text: &str) -> Result<CheckAnchorsOutcome, DbError> {
    let parsed = parse_anchor_lines(text);
    if parsed.entries.is_empty() {
        return Ok(CheckAnchorsOutcome::NoAnchors);
    }

    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let mut report = AnchorCheckReport {
        anchors: parsed.anchors,
        malformed: parsed.malformed,
        first_bad: None,
        chain_error: None,
    };
    let mut last_ids: Vec<i64> = parsed
        .entries
        .iter()
        .filter_map(|entry| match entry {
            AnchorEntry::Anchor { parsed, .. } if parsed.last_id > 0 => Some(parsed.last_id),
            _ => None,
        })
        .collect();
    last_ids.sort_unstable();
    last_ids.dedup();
    let mut checks = std::collections::HashMap::with_capacity(last_ids.len());
    if let Some(max_id) = last_ids.last().copied() {
        let rows: Vec<(i64, i64, Option<String>)> = sqlx::query_as(
            "SELECT id, n, row_hash FROM ( \
               SELECT id, row_hash, row_number() OVER (ORDER BY id) AS n \
               FROM audit_log WHERE id <= $1 \
             ) t WHERE id = ANY($2)",
        )
        .bind(max_id)
        .bind(&last_ids)
        .fetch_all(&mut *tx)
        .await?;
        for (id, n, row_hash) in rows {
            checks.insert(id, (n, row_hash));
        }
    }
    for entry in &parsed.entries {
        match entry {
            AnchorEntry::Malformed { line } => {
                if report.first_bad.is_none() {
                    report.first_bad = Some(format!("malformed anchor: {line}"));
                }
            }
            AnchorEntry::Anchor { line, parsed } => {
                if let Some(reason) = check_one_anchor(parsed, &checks) {
                    if report.first_bad.is_none() {
                        report.first_bad = Some(format!("anchor mismatch ({reason}): {line}"));
                    }
                }
            }
        }
    }
    tx.commit().await?;

    let verify = audit::verify_chain_report(pool).await?;
    if !verify.intact {
        let reason = verify.reason.unwrap_or_else(|| "not_intact".to_owned());
        report.chain_error = Some(match verify.at_id {
            Some(id) => format!("chain verification failed: reason={reason} at_id={id}"),
            None => format!("chain verification failed: reason={reason}"),
        });
    }
    Ok(CheckAnchorsOutcome::Report(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use sqlx::PgPool;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    fn fixed_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 20, 12, 34, 56).unwrap()
    }

    fn sample_snapshot() -> AnchorSnapshot {
        AnchorSnapshot {
            rows: 7,
            last_id: 7,
            head: "a".repeat(64),
        }
    }

    fn sample_line() -> String {
        sample_snapshot().format_line(fixed_time())
    }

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

    async fn append(pool: &PgPool, event_type: &str) -> crate::models::audit::AuditLog {
        crate::models::audit::append_chained(
            pool,
            crate::models::audit::AuditNew::new(
                crate::models::enums::ActorType::System,
                "test",
                event_type,
            ),
        )
        .await
        .unwrap()
    }

    fn spawn_loop(
        pool: PgPool,
        timing: AnchorTiming,
    ) -> (tokio::task::JoinHandle<()>, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let handle = tokio::spawn(run_anchor_loop(
            pool,
            move |line| sink.lock().unwrap().push(line.to_owned()),
            fixed_time,
            timing,
        ));
        (handle, lines)
    }

    async fn wait_for_lines(
        lines: &Arc<Mutex<Vec<String>>>,
        count: usize,
        timeout: Duration,
    ) -> Vec<String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            {
                let guard = lines.lock().unwrap();
                if guard.len() >= count {
                    return guard.clone();
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected {count} anchor lines within {timeout:?}, got {:?}",
                *lines.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn collect_sources(dir: &Path, excluded: &Path, out: &mut String) {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                collect_sources(&path, excluded, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") && path != excluded {
                let source = std::fs::read_to_string(&path).unwrap();
                let production = source
                    .rfind("#[cfg(test)]")
                    .map(|pos| &source[..pos])
                    .unwrap_or(&source);
                out.push_str(production);
                out.push('\n');
            }
        }
    }

    #[test]
    fn read_anchor_source_converts_invalid_utf8() {
        let path =
            std::env::temp_dir().join(format!("huginn-anchor-utf8-{}.log", std::process::id()));
        let mut bytes = vec![0xff, 0xfe, b'\n'];
        bytes.extend_from_slice(b"Dec 20 12:34:56 node huginn-hub[1]: ");
        bytes.extend_from_slice(sample_line().as_bytes());
        bytes.push(b'\n');
        std::fs::write(&path, bytes).unwrap();

        let result = read_anchor_source(path.to_str().unwrap());
        let _ = std::fs::remove_file(&path);
        let text = result.expect("non-UTF-8 bytes must not reject the whole file");
        assert!(text.contains('\u{fffd}'), "{text:?}");
        let parsed = parse_anchor_lines(&text);
        assert_eq!(parsed.anchors, 1, "{text:?}");
        assert_eq!(parsed.malformed, 0, "{text:?}");
    }

    #[test]
    fn anchor_line_format_and_parser_contract() {
        let line = sample_line();
        assert_eq!(
            line,
            format!(
                "huginn-audit-anchor v=1 rows=7 last_id=7 head={} at=2026-12-20T12:34:56Z",
                "a".repeat(64)
            )
        );
        let parsed = parse_anchor_line(&line);
        let AnchorLineParse::Anchor(anchor) = parsed else {
            panic!("plain anchor must parse: {parsed:?}");
        };
        assert_eq!(anchor.rows, 7);
        assert_eq!(anchor.last_id, 7);
        assert_eq!(anchor.head, "a".repeat(64));
        assert_eq!(anchor.at, fixed_time());

        for prefix in [
            "Dec 20 12:34:56 node huginn-hub[123]: ",
            "<134>Dec 20 12:34:56 node huginn-hub[123]: ",
            "2026-12-20T12:34:56+00:00 node huginn-hub: ",
            "Dec 20 12:34:56 node huginn-audit-anchor: ",
        ] {
            let prefixed = format!("{prefix}{line}");
            assert!(
                matches!(parse_anchor_line(&prefixed), AnchorLineParse::Anchor(_)),
                "prefixed anchor must parse: {prefixed}"
            );
        }
        assert_eq!(
            parse_anchor_line("just an ordinary log line"),
            AnchorLineParse::NotAnchor
        );
        for malformed in [
            "huginn-audit-anchor v=1 rows=x last_id=7 head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa at=2026-12-20T12:34:56Z",
            "huginn-audit-anchor v=2 rows=7 last_id=7 head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa at=2026-12-20T12:34:56Z",
            "huginn-audit-anchor v=1 rows=7 last_id=7 head=xyz at=2026-12-20T12:34:56Z",
            "huginn-audit-anchor v=1 rows=7 last_id=7 head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert_eq!(
                parse_anchor_line(malformed),
                AnchorLineParse::Malformed,
                "{malformed}"
            );
        }

        let malformed_line =
            "Dec 20 12:34:56 node huginn-hub[123]: huginn-audit-anchor v=1 rows=oops";
        let file = parse_anchor_lines(&format!("noise\n{line}\n{malformed_line}\n{line}\n"));
        assert_eq!(file.anchors, 2);
        assert_eq!(file.malformed, 1);
        assert_eq!(file.entries.len(), 3);
        assert!(parse_anchor_lines("no anchors here\n").entries.is_empty());
    }

    #[test]
    fn every_sensitive_event_type_is_written_in_audit_code() {
        let events = sensitive_event_types();
        assert!(events.len() >= 20, "sensitive list is unexpectedly small");
        for event in events {
            assert!(is_sensitive_event(event), "{event} must be sensitive");
        }
        for event in [
            "execute_action",
            "execute_command",
            "login",
            "task_cancelled",
        ] {
            assert!(!is_sensitive_event(event), "{event} must not be sensitive");
        }

        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let this_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/services/audit_anchor.rs");
        let mut sources = String::new();
        collect_sources(&src, &this_file, &mut sources);
        for event in events {
            let needle = format!("\"{event}\"");
            assert!(
                sources.contains(&needle),
                "sensitive event type {event} is not written to the audit log in src/"
            );
        }
    }

    #[tokio::test]
    async fn startup_anchor_is_emitted_on_empty_database_with_injected_clock() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let (handle, lines) = spawn_loop(
            pool.clone(),
            AnchorTiming {
                period: Duration::from_secs(10),
                min_gap: Duration::from_millis(20),
            },
        );
        let got = wait_for_lines(&lines, 1, Duration::from_secs(3)).await;
        assert_eq!(
            got[0],
            format!(
                "huginn-audit-anchor v=1 rows=0 last_id=0 head={GENESIS_HASH} at=2026-12-20T12:34:56Z"
            )
        );
        handle.abort();
    }

    #[tokio::test]
    async fn periodic_anchor_is_emitted_without_events() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let (handle, lines) = spawn_loop(
            pool.clone(),
            AnchorTiming {
                period: Duration::from_millis(120),
                min_gap: Duration::from_millis(10),
            },
        );
        let got = wait_for_lines(&lines, 2, Duration::from_secs(3)).await;
        assert!(got[0].starts_with("huginn-audit-anchor v=1 rows=0 last_id=0 "));
        assert_eq!(got[1], got[0], "periodic anchor repeats the same state");
        handle.abort();
    }

    #[tokio::test]
    async fn sensitive_event_triggers_anchor_and_non_sensitive_does_not() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let (handle, lines) = spawn_loop(
            pool.clone(),
            AnchorTiming {
                period: Duration::from_secs(10),
                min_gap: Duration::from_millis(30),
            },
        );
        wait_for_lines(&lines, 1, Duration::from_secs(3)).await;

        append(&pool, "execute_action").await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            lines.lock().unwrap().len(),
            1,
            "non-sensitive event must not trigger an anchor"
        );

        let row = append(&pool, "settings_update").await;
        let got = wait_for_lines(&lines, 2, Duration::from_secs(3)).await;
        let AnchorLineParse::Anchor(anchor) = parse_anchor_line(&got[1]) else {
            panic!("anchor line must parse: {}", got[1]);
        };
        assert_eq!(anchor.rows, 2);
        assert_eq!(anchor.last_id, row.id);
        assert_eq!(anchor.head, row.row_hash);
        assert_eq!(anchor.at, fixed_time());
        handle.abort();
    }

    #[tokio::test]
    async fn sensitive_events_are_batched_at_most_one_line_per_min_gap() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let (handle, lines) = spawn_loop(
            pool.clone(),
            AnchorTiming {
                period: Duration::from_secs(10),
                min_gap: Duration::from_millis(500),
            },
        );
        wait_for_lines(&lines, 1, Duration::from_secs(3)).await;

        let mut last = None;
        for event in [
            "settings_update",
            "toggle_unrestricted",
            "approve",
            "revoke",
            "mcp_token_created",
        ] {
            last = Some(append(&pool, event).await);
        }
        let last = last.unwrap();
        let got = wait_for_lines(&lines, 2, Duration::from_secs(3)).await;
        let AnchorLineParse::Anchor(anchor) = parse_anchor_line(&got[1]) else {
            panic!("anchor line must parse: {}", got[1]);
        };
        assert_eq!(anchor.rows, 5);
        assert_eq!(anchor.last_id, last.id);
        assert_eq!(anchor.head, last.row_hash);

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            lines.lock().unwrap().len(),
            2,
            "burst of sensitive events must coalesce into one anchor line"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn failed_startup_anchor_is_retried_without_new_event() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        sqlx::query("ALTER TABLE audit_chain_head RENAME TO audit_chain_head_off")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE audit_log RENAME TO audit_log_off")
            .execute(&pool)
            .await
            .unwrap();

        let (handle, lines) = spawn_loop(
            pool.clone(),
            AnchorTiming {
                period: Duration::from_secs(10),
                min_gap: Duration::from_millis(50),
            },
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            lines.lock().unwrap().len(),
            0,
            "the startup read must fail while the tables are renamed"
        );

        sqlx::query("ALTER TABLE audit_chain_head_off RENAME TO audit_chain_head")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE audit_log_off RENAME TO audit_log")
            .execute(&pool)
            .await
            .unwrap();

        let got = wait_for_lines(&lines, 1, Duration::from_secs(2)).await;
        assert_eq!(
            got[0],
            format!(
                "huginn-audit-anchor v=1 rows=0 last_id=0 head={GENESIS_HASH} at=2026-12-20T12:34:56Z"
            )
        );
        handle.abort();
    }

    #[tokio::test]
    async fn anchor_falls_back_to_last_row_when_chain_head_is_missing() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        append(&pool, "login").await;
        let second = append(&pool, "login").await;
        sqlx::query("DELETE FROM audit_chain_head WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();

        let snapshot = read_anchor_snapshot(&pool).await.unwrap();
        assert_eq!(
            snapshot,
            AnchorSnapshot {
                rows: 2,
                last_id: second.id,
                head: second.row_hash.clone(),
            }
        );

        let (handle, lines) = spawn_loop(
            pool.clone(),
            AnchorTiming {
                period: Duration::from_secs(10),
                min_gap: Duration::from_millis(20),
            },
        );
        let got = wait_for_lines(&lines, 1, Duration::from_secs(3)).await;
        let AnchorLineParse::Anchor(anchor) = parse_anchor_line(&got[0]) else {
            panic!("anchor line must parse: {}", got[0]);
        };
        assert_eq!(anchor.rows, 2);
        assert_eq!(anchor.last_id, second.id);
        assert_eq!(anchor.head, second.row_hash);
        handle.abort();
    }

    #[tokio::test]
    async fn check_anchors_detects_full_chain_and_head_rewrite_that_verify_accepts() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        for _ in 0..3 {
            append(&pool, "login").await;
        }
        let snapshot = read_anchor_snapshot(&pool).await.unwrap();
        let anchor_line = snapshot.format_line(fixed_time());

        let rows = crate::models::audit::get_all_ordered(&pool).await.unwrap();
        assert_eq!(rows.len(), 3);
        let mut prev = GENESIS_HASH.to_owned();
        let mut last_id = 0;
        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        for mut row in rows {
            row.event_type = format!("rewritten_{}", row.event_type);
            let hash = crate::security::audit::compute_row_hash(&prev, &row.hash_fields());
            sqlx::query(
                "UPDATE audit_log SET event_type = $2, prev_hash = $3, row_hash = $4 WHERE id = $1",
            )
            .bind(row.id)
            .bind(&row.event_type)
            .bind(&prev)
            .bind(&hash)
            .execute(&pool)
            .await
            .unwrap();
            prev = hash;
            last_id = row.id;
        }
        sqlx::query(
            "UPDATE audit_chain_head SET row_count = 3, last_id = $1, last_hash = $2 WHERE id = 1",
        )
        .bind(last_id)
        .bind(&prev)
        .execute(&pool)
        .await
        .unwrap();

        let verify = crate::models::audit::verify_chain_report(&pool)
            .await
            .unwrap();
        assert!(
            verify.intact,
            "the attacker made the database self-consistent: {verify:?}"
        );

        let outcome = check_anchors_text(&pool, &anchor_line).await.unwrap();
        let CheckAnchorsOutcome::Report(report) = outcome else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.anchors, 1);
        assert_eq!(report.malformed, 0);
        assert!(
            report.first_bad.is_some(),
            "the old out-of-database anchor must be reported as false"
        );
        assert!(
            report.chain_error.is_none(),
            "verify accepted the rewritten database; only the anchor can catch it"
        );
    }

    #[tokio::test]
    async fn check_anchors_detects_deleted_end_row() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        append(&pool, "login").await;
        append(&pool, "login").await;
        let last = append(&pool, "login").await;
        let snapshot = read_anchor_snapshot(&pool).await.unwrap();
        let anchor_line = snapshot.format_line(fixed_time());

        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(last.id)
            .execute(&pool)
            .await
            .unwrap();

        let outcome = check_anchors_text(&pool, &anchor_line).await.unwrap();
        let CheckAnchorsOutcome::Report(report) = outcome else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 1);
        assert!(
            report.first_bad.is_some(),
            "deleting the newest row must falsify the anchor"
        );
    }

    #[tokio::test]
    async fn check_anchors_handles_out_of_order_and_duplicate_anchors() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut snapshots = Vec::new();
        for _ in 0..3 {
            append(&pool, "login").await;
            snapshots.push(read_anchor_snapshot(&pool).await.unwrap());
        }
        let lines: Vec<String> = snapshots
            .iter()
            .map(|snapshot| snapshot.format_line(fixed_time()))
            .collect();

        let text = format!("{}\n{}\n{}\n{}\n", lines[1], lines[0], lines[1], lines[2]);
        let CheckAnchorsOutcome::Report(report) = check_anchors_text(&pool, &text).await.unwrap()
        else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 0, "{report:?}");
        assert_eq!(report.anchors, 4);
        assert_eq!(report.malformed, 0);
        assert!(report.first_bad.is_none());
        assert!(report.chain_error.is_none());

        let mut bad_row1 = snapshots[0].clone();
        bad_row1.rows = 99;
        let mut bad_row3 = snapshots[2].clone();
        bad_row3.head = "b".repeat(64);
        let bad_row1_line = bad_row1.format_line(fixed_time());
        let bad_row3_line = bad_row3.format_line(fixed_time());
        let text = format!("{}\n{bad_row1_line}\n{bad_row3_line}\n", lines[1]);
        let CheckAnchorsOutcome::Report(report) = check_anchors_text(&pool, &text).await.unwrap()
        else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 1);
        let first_bad = report.first_bad.expect("first bad anchor");
        assert!(
            first_bad.contains("rows 99 does not match 1 rows up to id 1"),
            "{first_bad}"
        );
        assert!(first_bad.contains(&bad_row1_line), "{first_bad}");
    }

    #[tokio::test]
    async fn check_anchors_reports_absent_id_in_middle_in_file_order() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut snapshots = Vec::new();
        for _ in 0..3 {
            let row = append(&pool, "login").await;
            snapshots.push((row.id, read_anchor_snapshot(&pool).await.unwrap()));
        }
        let lines: Vec<String> = snapshots
            .iter()
            .map(|(_, snapshot)| snapshot.format_line(fixed_time()))
            .collect();
        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(snapshots[1].0)
            .execute(&pool)
            .await
            .unwrap();

        let text = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[2]);
        let CheckAnchorsOutcome::Report(report) = check_anchors_text(&pool, &text).await.unwrap()
        else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 1);
        let first_bad = report.first_bad.expect("first bad anchor");
        assert!(
            first_bad.contains(&format!("last_id {} not found", snapshots[1].0)),
            "{first_bad}"
        );
        assert!(first_bad.contains(&lines[1]), "{first_bad}");
    }

    #[tokio::test]
    async fn check_anchors_detects_deleted_row_before_anchor() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        append(&pool, "login").await;
        let deleted = append(&pool, "login").await;
        let last = append(&pool, "login").await;
        let snapshot = read_anchor_snapshot(&pool).await.unwrap();
        let anchor_line = snapshot.format_line(fixed_time());
        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(deleted.id)
            .execute(&pool)
            .await
            .unwrap();

        let CheckAnchorsOutcome::Report(report) =
            check_anchors_text(&pool, &anchor_line).await.unwrap()
        else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 1);
        let first_bad = report.first_bad.expect("first bad anchor");
        assert!(
            first_bad.contains(&format!(
                "rows 3 does not match 2 rows up to id {}",
                last.id
            )),
            "{first_bad}"
        );
    }

    #[tokio::test]
    async fn check_anchors_reads_anchors_in_a_single_query() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut snapshots = Vec::new();
        for _ in 0..4 {
            append(&pool, "login").await;
            snapshots.push(read_anchor_snapshot(&pool).await.unwrap());
        }
        let text = snapshots
            .iter()
            .map(|snapshot| snapshot.format_line(fixed_time()))
            .collect::<Vec<_>>()
            .join("\n");

        sqlx::query("ALTER TABLE audit_log RENAME TO audit_log_base")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE VIEW audit_log AS SELECT * FROM audit_log_base \
             WHERE (SELECT set_config('huginn.test_query_count', \
               (coalesce(current_setting('huginn.test_query_count', true), '0')::int + 1)::text, \
               false)) IS NOT NULL",
        )
        .execute(&pool)
        .await
        .unwrap();

        let url = std::env::var("HUGINN_TEST_DATABASE_URL").unwrap();
        let counted_pool = crate::db::connect(&url, 1).await.unwrap();
        sqlx::query("SELECT set_config('huginn.test_query_count', '0', false)")
            .execute(&counted_pool)
            .await
            .unwrap();

        let CheckAnchorsOutcome::Report(report) =
            check_anchors_text(&counted_pool, &text).await.unwrap()
        else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 0, "{report:?}");

        let (queries,): (i32,) =
            sqlx::query_as("SELECT current_setting('huginn.test_query_count', true)::int")
                .fetch_one(&counted_pool)
                .await
                .unwrap();
        assert_eq!(
            queries, 2,
            "expected one anchor query plus one chain verification query, got {queries}"
        );
    }

    #[tokio::test]
    async fn check_anchors_accepts_journald_prefix_and_reports_malformed_and_no_anchors() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        append(&pool, "login").await;
        append(&pool, "login").await;
        let snapshot = read_anchor_snapshot(&pool).await.unwrap();
        let line = snapshot.format_line(fixed_time());

        let prefixed = format!(
            "Dec 20 12:34:56 node huginn-hub[123]: {line}\n\
             an unrelated log line\n"
        );
        let outcome = check_anchors_text(&pool, &prefixed).await.unwrap();
        let CheckAnchorsOutcome::Report(report) = outcome else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 0, "{report:?}");
        assert_eq!(report.anchors, 1);
        assert_eq!(report.malformed, 0);
        assert!(report.first_bad.is_none());
        assert!(report.chain_error.is_none());

        let mixed = format!(
            "{prefixed}\
             Dec 20 12:34:57 node huginn-hub[123]: huginn-audit-anchor v=1 rows=oops last_id=1 head=xyz at=bad\n"
        );
        let outcome = check_anchors_text(&pool, &mixed).await.unwrap();
        let CheckAnchorsOutcome::Report(report) = outcome else {
            panic!("expected report");
        };
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.malformed, 1, "malformed anchors must be counted");
        assert!(
            report
                .first_bad
                .as_deref()
                .is_some_and(|bad| bad.contains("malformed")),
            "malformed anchor must be reported: {report:?}"
        );

        let outcome = check_anchors_text(&pool, "just a log line\nno anchors\n")
            .await
            .unwrap();
        assert_eq!(outcome, CheckAnchorsOutcome::NoAnchors);
        assert_eq!(outcome.exit_code(), 2);
    }
}
