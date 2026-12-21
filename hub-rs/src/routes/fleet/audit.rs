//! Audit log routes (`app/api/routes/audit.py`) + the chained append every
//! audited fleet action uses.
//!
//! `record()` is the only supported way to write to `audit_log`: it appends one
//! immutable entry extending the tamper-evident hash chain
//! (`row_hash = sha256(prev_hash || canonical(fields))`), serialized by the
//! transaction-level advisory lock exactly like `app/core/audit.record`.
//! `GET /api/audit/verify` recomputes the whole chain with
//! `security::audit::verify_chain`.

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::DbError;
use crate::error::ApiError;
use crate::models::audit::{self, AuditLog, AuditNew};
use crate::models::enums::ActorType;

use super::{
    client_ip, db_err, map_path_rejection, require_admin, require_operator, ts, FleetState,
    RouteError,
};

/// Append one audit entry, extending the hash chain.
///
/// Hashing happens inside `models::audit::append_chained`'s advisory-lock
/// transaction, so concurrent appends cannot fork the chain (parity with
/// `app/core/audit.record`).
pub async fn record(pool: &sqlx::PgPool, new: AuditNew) -> Result<AuditLog, DbError> {
    audit::append_chained(pool, new).await
}

/// Append one audit entry inside the caller's transaction so the domain change
/// and its audit trail commit together. Call [`notify_committed`] after commit.
pub async fn record_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    new: AuditNew,
) -> Result<AuditLog, DbError> {
    audit::append_chained_on(tx, new).await
}

/// Fire the sensitive-event anchor notification after the transaction
/// carrying `row` committed.
pub fn notify_committed(row: &AuditLog) {
    crate::services::audit_anchor::notify_if_sensitive(&row.event_type);
}

/// Verify the persisted chain and report whether it is intact.
pub async fn verify_chain(pool: &sqlx::PgPool) -> Result<bool, DbError> {
    Ok(audit::verify_chain_report(pool).await?.intact)
}

// ---------------------------------------------------------------------------
// Wire shape (app/schemas/audit.py)
// ---------------------------------------------------------------------------

/// `AuditEntryOut`.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEntryOut {
    pub id: i64,
    #[serde(with = "ts")]
    pub ts: DateTime<Utc>,
    pub actor_type: ActorType,
    pub actor_id: String,
    /// Human-friendly actor: username for users, "mcp · <username>" for the
    /// agent, else the raw id.
    pub actor_label: Option<String>,
    pub event_type: String,
    pub vm_id: Option<Uuid>,
    pub action_name: Option<String>,
    pub command: Option<String>,
    pub result_status: Option<String>,
    pub exit_code: Option<i32>,
    pub detail: serde_json::Value,
    pub source_ip: Option<String>,
}

/// `audit._label_for` — human-friendly actor label for an audit row.
fn label_for(row: &AuditLog, usernames: &HashMap<Uuid, String>) -> String {
    match row.actor_type {
        // MCP on-behalf-of: actor_id is the user's UUID → "mcp · <username>".
        ActorType::Agent => match Uuid::parse_str(&row.actor_id)
            .ok()
            .and_then(|id| usernames.get(&id))
        {
            Some(username) => format!("mcp · {username}"),
            None => "mcp".to_owned(),
        },
        ActorType::User => Uuid::parse_str(&row.actor_id)
            .ok()
            .and_then(|id| usernames.get(&id))
            .cloned()
            .unwrap_or_else(|| row.actor_id.clone()),
        // System events: login_failed records the attempted username as actor_id.
        ActorType::System => row.actor_id.clone(),
    }
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// `/api/audit` router.
pub fn router(state: FleetState) -> Router {
    Router::new()
        .route("/api/audit", get(list_audit))
        .route("/api/audit/verify", get(verify_audit))
        .with_state(state)
}

/// Query for `GET /api/audit`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListAuditQuery {
    #[serde(default)]
    pub vm_id: Option<Uuid>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_limit() -> i64 {
    100
}

async fn list_audit(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: super::Peer,
    query: Result<Query<ListAuditQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, super::peer_addr(peer));
    let principal = require_operator(&state, &headers, ip.as_deref()).await?;
    let Query(query) = query.map_err(map_path_rejection)?;
    if !(1..=1000).contains(&query.limit) {
        return Err(ApiError::unprocessable_entity("limit must be between 1 and 1000").into());
    }

    let allowed = super::accessible_vm_ids(&state.pool, &principal)
        .await
        .map_err(db_err)?;
    let rows = match allowed.as_deref() {
        None => audit::list_filtered(
            &state.pool,
            query.vm_id,
            query.event_type.as_deref(),
            query.limit,
        )
        .await
        .map_err(db_err)?,
        Some(ids) => {
            if let Some(vm_id) = query.vm_id {
                super::execution::require_vm_access(&state, &principal, vm_id).await?;
            }
            audit::list_filtered_scoped(
                &state.pool,
                query.vm_id,
                query.event_type.as_deref(),
                query.limit,
                Some(ids),
                Some(&principal.actor_id),
            )
            .await
            .map_err(db_err)?
        }
    };

    // Resolve user actor_ids to usernames. Agent rows whose actor_id is a UUID
    // are MCP-on-behalf-of actions — resolved too, so the label can show
    // "mcp · <username>".
    let mut ids: Vec<Uuid> = rows
        .iter()
        .filter(|row| matches!(row.actor_type, ActorType::User | ActorType::Agent))
        .filter_map(|row| Uuid::parse_str(&row.actor_id).ok())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let mut usernames: HashMap<Uuid, String> = HashMap::new();
    for id in ids {
        match crate::models::user::get_by_id(&state.pool, id).await {
            Ok(Some(user)) => {
                usernames.insert(id, user.username);
            }
            Ok(None) => {}
            Err(e) => return Err(db_err(e)),
        }
    }

    let out: Vec<AuditEntryOut> = rows
        .iter()
        .map(|row| AuditEntryOut {
            id: row.id,
            ts: row.ts,
            actor_type: row.actor_type,
            actor_id: row.actor_id.clone(),
            actor_label: Some(label_for(row, &usernames)),
            event_type: row.event_type.clone(),
            vm_id: row.vm_id,
            action_name: row.action_name.clone(),
            command: row.command.clone(),
            result_status: row.result_status.clone(),
            exit_code: row.exit_code,
            detail: row.detail.clone(),
            source_ip: row.source_ip.clone(),
        })
        .collect();
    Ok(Json(out))
}

async fn verify_audit(
    State(state): State<FleetState>,
    headers: HeaderMap,
    peer: super::Peer,
) -> Result<impl IntoResponse, RouteError> {
    let ip = client_ip(&headers, &state.config, super::peer_addr(peer));
    let _principal = require_admin(&state, &headers, ip.as_deref()).await?;
    let report = audit::verify_chain_report(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(report))
}

/// Convenience builder used by the audited fleet actions.
pub fn entry(actor_type: ActorType, actor_id: &str, event_type: &str) -> AuditNew {
    AuditNew::new(actor_type, actor_id, event_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::audit::{compute_row_hash, verify_chain as verify_entries, AuditEntry};

    fn sample_row(event_type: &str) -> AuditNew {
        let mut new = entry(
            ActorType::User,
            "00000000-0000-0000-0000-0000000000aa",
            event_type,
        );
        new.vm_id = Some(Uuid::nil());
        new.action_name = Some("restart_service".into());
        new.detail = serde_json::json!({"service": "nginx"});
        new.source_ip = Some("10.89.0.2".into());
        new
    }

    /// Build the chained (prev_hash, row_hash) pair the writer commits to.
    fn chain(entries: &[AuditNew]) -> Vec<AuditEntry> {
        let mut prev = crate::security::audit::GENESIS_HASH.to_owned();
        entries
            .iter()
            .map(|new| {
                let row_hash = compute_row_hash(&prev, &new.hash_fields());
                let entry = AuditEntry {
                    prev_hash: prev.clone(),
                    row_hash: row_hash.clone(),
                    fields: new.hash_fields(),
                };
                prev = row_hash;
                entry
            })
            .collect()
    }

    async fn record_entry(
        pool: &sqlx::PgPool,
        actor_type: ActorType,
        actor_id: &str,
        event_type: &str,
        vm_id: Option<Uuid>,
    ) {
        let mut new = entry(actor_type, actor_id, event_type);
        new.vm_id = vm_id;
        record(pool, new).await.unwrap();
    }

    /// End-to-end exercise of the C7 audit-list VM scope against a live
    /// PostgreSQL (skipped unless `HUGINN_TEST_DATABASE_URL` is set, like the
    /// execution live test).
    #[tokio::test]
    async fn audit_list_is_scoped_to_accessible_vms() {
        use axum::body::Body;
        use axum::http::StatusCode;
        use serde_json::json;

        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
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

        let state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "mcp-service-token".into(),
                ..crate::config::Config::default()
            },
        );
        let app = crate::routes::fleet::router(state.clone());
        let body_json = super::super::testing::body_json;

        let vm_a = crate::models::vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-a", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        crate::models::vm::approve(&pool, vm_a.id, None)
            .await
            .unwrap()
            .unwrap();
        let vm_b = crate::models::vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-b", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        crate::models::vm::approve(&pool, vm_b.id, None)
            .await
            .unwrap()
            .unwrap();

        let make_user =
            |username: &str, role: crate::models::UserRole| crate::models::user::UserNew {
                username: username.into(),
                password_hash: Some("h".into()),
                role,
                is_active: true,
                ..Default::default()
            };
        let operator = crate::models::user::create(
            &pool,
            make_user("limited-op", crate::models::UserRole::Operator),
        )
        .await
        .unwrap();
        let admin = crate::models::user::create(
            &pool,
            make_user("admin-op", crate::models::UserRole::Admin),
        )
        .await
        .unwrap();
        crate::models::user::replace_vm_access(&pool, operator.id, &[vm_a.id])
            .await
            .unwrap();

        // Entries in insertion order (newest = last).
        let op_id = operator.id.to_string();
        record_entry(&pool, ActorType::User, &op_id, "login", None).await;
        record_entry(
            &pool,
            ActorType::User,
            &admin.id.to_string(),
            "settings_update",
            None,
        )
        .await;
        record_entry(&pool, ActorType::System, &op_id, "login_failed", None).await;
        record_entry(&pool, ActorType::Agent, &op_id, "mcp_execute", None).await;
        record_entry(
            &pool,
            ActorType::User,
            &admin.id.to_string(),
            "vm_a_action",
            Some(vm_a.id),
        )
        .await;
        record_entry(
            &pool,
            ActorType::User,
            &admin.id.to_string(),
            "vm_b_action",
            Some(vm_b.id),
        )
        .await;
        record_entry(
            &pool,
            ActorType::User,
            &admin.id.to_string(),
            "old_action_a",
            Some(vm_a.id),
        )
        .await;
        record_entry(
            &pool,
            ActorType::User,
            &admin.id.to_string(),
            "new_action_b",
            Some(vm_b.id),
        )
        .await;

        let token = |user: &crate::models::user::User| {
            state
                .security
                .jwt()
                .create_access_token(
                    &user.id.to_string(),
                    user.role.as_str(),
                    60,
                    user.session_epoch,
                )
                .unwrap()
        };
        let get = |uri: String, token: &str| {
            axum::http::Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };

        // 1. A limited operator sees VM A entries and their own non-VM entries
        //    (user or MCP agent), never VM B or another user's non-VM entries.
        let op_token = token(&operator);
        let response = tower::ServiceExt::oneshot(app.clone(), get("/api/audit".into(), &op_token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let op_list = body_json(response).await;
        let events: Vec<&str> = op_list
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(
            events,
            vec!["old_action_a", "vm_a_action", "mcp_execute", "login"]
        );
        assert!(
            op_list
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["vm_id"].is_null() || row["vm_id"] == json!(vm_a.id.to_string())),
            "only VM A (and own non-VM entries) may be listed"
        );

        // 2. ?vm_id=B is 403, ?vm_id=A is 200.
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            get(format!("/api/audit?vm_id={}", vm_b.id), &op_token),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_json(response).await,
            json!({"detail": "access to this VM denied"})
        );
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            get(format!("/api/audit?vm_id={}", vm_a.id), &op_token),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let vm_a_list = body_json(response).await;
        let vm_a_events: Vec<&str> = vm_a_list
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(vm_a_events, vec!["old_action_a", "vm_a_action"]);

        // 3. limit=1 with a newer VM B row and an older VM A row returns A:
        //    the scope filter runs in SQL before LIMIT.
        let response =
            tower::ServiceExt::oneshot(app.clone(), get("/api/audit?limit=1".into(), &op_token))
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let limited = body_json(response).await;
        assert_eq!(limited.as_array().unwrap().len(), 1);
        assert_eq!(limited[0]["event_type"], "old_action_a");
        assert_eq!(limited[0]["vm_id"], vm_a.id.to_string());

        // 4. A human admin sees everything; an MCP token on behalf of the
        //    limited operator gets the same filtered list.
        let admin_token = token(&admin);
        let response =
            tower::ServiceExt::oneshot(app.clone(), get("/api/audit".into(), &admin_token))
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let admin_list = body_json(response).await;
        assert_eq!(admin_list.as_array().unwrap().len(), 8);
        let admin_events: Vec<&str> = admin_list
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["event_type"].as_str().unwrap())
            .collect();
        assert!(admin_events.contains(&"settings_update"));
        assert!(admin_events.contains(&"new_action_b"));
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            get(format!("/api/audit?vm_id={}", vm_b.id), &admin_token),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let plaintext = "operator-mcp-token";
        crate::models::mcp_token::create(
            &pool,
            crate::models::mcp_token::McpTokenNew {
                user_id: operator.id,
                token_hash: state.security.hash_secret(plaintext),
                name: "audit-scope".into(),
                allowed_ip: None,
                expires_in_days: 90,
            },
        )
        .await
        .unwrap();
        let mcp_get = |uri: String| {
            axum::http::Request::builder()
                .uri(uri)
                .header("x-mcp-service-token", "mcp-service-token")
                .header("x-mcp-on-behalf-of", plaintext)
                .body(Body::empty())
                .unwrap()
        };
        let response = tower::ServiceExt::oneshot(app.clone(), mcp_get("/api/audit".into()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await, op_list);
        let response = tower::ServiceExt::oneshot(
            app.clone(),
            mcp_get(format!("/api/audit?vm_id={}", vm_b.id)),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        drop(guard);
    }

    #[test]
    fn written_chain_verifies() {
        let entries = chain(&[sample_row("approve"), sample_row("execute_action")]);
        assert!(verify_entries(&entries));
    }

    #[test]
    fn tampering_is_detected() {
        let entries = chain(&[sample_row("approve"), sample_row("execute_action")]);

        let mut rewritten = entries.clone();
        rewritten[1].fields["event_type"] = serde_json::json!("tampered");
        assert!(!verify_entries(&rewritten), "edited detail breaks the hash");

        let mut relinked = entries.clone();
        relinked[1].prev_hash = "1".repeat(64);
        assert!(!verify_entries(&relinked), "unlinked rows break the chain");

        let mut dropped = entries.clone();
        dropped.remove(0);
        assert!(
            !verify_entries(&dropped),
            "dropping the head breaks the chain"
        );
    }

    #[test]
    fn row_hash_of_a_loaded_row_matches_its_write_time_hash() {
        // `verify_chain` rebuilds the hashed dict from a persisted row: it must
        // be byte-identical to the one `record()` hashed.
        let new = sample_row("execute_command");
        let mut row = AuditLog {
            id: 7,
            ts: Utc::now(),
            actor_type: new.actor_type,
            actor_id: new.actor_id.clone(),
            event_type: new.event_type.clone(),
            vm_id: new.vm_id,
            action_name: new.action_name.clone(),
            command: None,
            result_status: None,
            exit_code: None,
            detail: new.detail.clone(),
            source_ip: new.source_ip.clone(),
            prev_hash: crate::security::audit::GENESIS_HASH.into(),
            row_hash: String::new(),
            hash_version: audit::HASH_VERSION_LEGACY,
        };
        row.row_hash = compute_row_hash(&row.prev_hash, &row.hash_fields());
        assert_eq!(
            row.row_hash,
            compute_row_hash(crate::security::audit::GENESIS_HASH, &new.hash_fields())
        );
    }

    #[test]
    fn entry_out_matches_the_python_schema() {
        let new = sample_row("approve");
        let row = AuditLog {
            id: 2,
            ts: Utc::now(),
            actor_type: new.actor_type,
            actor_id: new.actor_id.clone(),
            event_type: new.event_type.clone(),
            vm_id: new.vm_id,
            action_name: new.action_name.clone(),
            command: None,
            result_status: None,
            exit_code: None,
            detail: new.detail.clone(),
            source_ip: new.source_ip.clone(),
            prev_hash: crate::security::audit::GENESIS_HASH.into(),
            row_hash: "f".repeat(64),
            hash_version: audit::HASH_VERSION_LEGACY,
        };
        let mut usernames = HashMap::new();
        usernames.insert(Uuid::parse_str(&row.actor_id).unwrap(), "admin".to_owned());
        let out = AuditEntryOut {
            id: row.id,
            ts: row.ts,
            actor_type: row.actor_type,
            actor_id: row.actor_id.clone(),
            actor_label: Some(label_for(&row, &usernames)),
            event_type: row.event_type.clone(),
            vm_id: row.vm_id,
            action_name: row.action_name.clone(),
            command: row.command.clone(),
            result_status: row.result_status.clone(),
            exit_code: row.exit_code,
            detail: row.detail.clone(),
            source_ip: row.source_ip.clone(),
        };
        let value = serde_json::to_value(&out).unwrap();
        assert_eq!(value["id"], 2);
        assert_eq!(value["actor_type"], "user");
        assert_eq!(value["actor_label"], "admin");
        assert_eq!(value["event_type"], "approve");
        assert_eq!(value["detail"]["service"], "nginx");
        assert!(value["command"].is_null());
        assert!(
            value.get("prev_hash").is_none(),
            "chain internals stay private"
        );
    }

    #[test]
    fn actor_labels_match_python() {
        let mut usernames = HashMap::new();
        let user_id = Uuid::new_v4();
        usernames.insert(user_id, "alice".to_owned());

        let mut row = AuditLog {
            id: 1,
            ts: Utc::now(),
            actor_type: ActorType::User,
            actor_id: user_id.to_string(),
            event_type: "login".into(),
            vm_id: None,
            action_name: None,
            command: None,
            result_status: None,
            exit_code: None,
            detail: serde_json::json!({}),
            source_ip: None,
            prev_hash: String::new(),
            row_hash: String::new(),
            hash_version: audit::HASH_VERSION_LEGACY,
        };
        assert_eq!(label_for(&row, &usernames), "alice");

        row.actor_type = ActorType::Agent;
        assert_eq!(label_for(&row, &usernames), "mcp · alice");
        row.actor_id = Uuid::new_v4().to_string();
        assert_eq!(label_for(&row, &usernames), "mcp");
        row.actor_id = "hermes".into();
        assert_eq!(label_for(&row, &usernames), "mcp");

        row.actor_type = ActorType::System;
        row.actor_id = "someone".into();
        assert_eq!(label_for(&row, &usernames), "someone");

        row.actor_type = ActorType::User;
        assert_eq!(
            label_for(&row, &usernames),
            "someone",
            "unknown user keeps the id"
        );
    }

    // -----------------------------------------------------------------------
    // Live chain verification (skipped unless HUGINN_TEST_DATABASE_URL is set)
    // -----------------------------------------------------------------------

    async fn audit_app(pool: &sqlx::PgPool) -> (axum::Router, String) {
        let state = FleetState::new(
            pool.clone(),
            crate::config::Config {
                mcp_service_token: "mcp-service-token".into(),
                ..crate::config::Config::default()
            },
        );
        let app = crate::routes::fleet::router(state.clone());
        let admin = crate::models::user::create(
            pool,
            crate::models::user::UserNew {
                username: "audit-admin".into(),
                password_hash: Some("h".into()),
                role: crate::models::UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let token = state
            .security
            .jwt()
            .create_access_token(
                &admin.id.to_string(),
                admin.role.as_str(),
                60,
                admin.session_epoch,
            )
            .unwrap();
        (app, token)
    }

    async fn fresh_live_db(url: &str) -> sqlx::PgPool {
        let pool = crate::db::connect(url, 8).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        crate::db::run_migrations(&pool).await.expect("migrations");
        pool
    }

    async fn verify_json(app: &axum::Router, token: &str) -> serde_json::Value {
        use axum::body::Body;
        use axum::http::StatusCode;

        let request = axum::http::Request::builder()
            .uri("/api/audit/verify")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app.clone(), request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        super::super::testing::body_json(response).await
    }

    async fn record_event(
        pool: &sqlx::PgPool,
        event_type: &str,
        detail: serde_json::Value,
    ) -> AuditLog {
        let mut new = entry(
            ActorType::User,
            "00000000-0000-0000-0000-0000000000aa",
            event_type,
        );
        new.detail = detail;
        record(pool, new).await.unwrap()
    }

    async fn apply_migrations_through_12(pool: &sqlx::PgPool) {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS _sqlx_migrations ( \
                 version BIGINT PRIMARY KEY, \
                 description TEXT NOT NULL, \
                 installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), \
                 success BOOLEAN NOT NULL, \
                 checksum BYTEA NOT NULL, \
                 execution_time BIGINT NOT NULL)",
        )
        .execute(pool)
        .await
        .unwrap();
        for migration in crate::db::MIGRATIONS
            .migrations
            .iter()
            .filter(|m| m.version <= 12)
        {
            sqlx::raw_sql(&migration.sql).execute(pool).await.unwrap();
            sqlx::query(
                "INSERT INTO _sqlx_migrations \
                     (version, description, installed_on, success, checksum, execution_time) \
                 VALUES ($1, $2, now(), true, $3, 0) \
                 ON CONFLICT (version) DO NOTHING",
            )
            .bind(migration.version)
            .bind(&*migration.description)
            .bind(&*migration.checksum)
            .execute(pool)
            .await
            .unwrap();
        }
    }

    async fn insert_legacy_row(
        pool: &sqlx::PgPool,
        new: &AuditNew,
        prev_hash: &str,
    ) -> (i64, String) {
        let row_hash = compute_row_hash(prev_hash, &new.hash_fields());
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO audit_log \
                 (ts, actor_type, actor_id, event_type, vm_id, action_name, command, \
                  result_status, exit_code, detail, source_ip, prev_hash, row_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
             RETURNING id",
        )
        .bind(Utc::now())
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
        .bind(prev_hash)
        .bind(&row_hash)
        .fetch_one(pool)
        .await
        .unwrap();
        (id, row_hash)
    }

    #[tokio::test]
    async fn live_verify_detects_changed_ts() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        let first = record_event(&pool, "first", serde_json::json!({})).await;
        let second = record_event(&pool, "second", serde_json::json!({})).await;

        let ok = verify_json(&app, &token).await;
        assert_eq!(ok["intact"], serde_json::json!(true), "{ok}");

        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("UPDATE audit_log SET ts = ts + interval '1 second' WHERE id = $1")
            .bind(first.id)
            .execute(&pool)
            .await
            .unwrap();
        let bad = verify_json(&app, &token).await;
        assert_eq!(
            bad["intact"],
            serde_json::json!(false),
            "a changed ts must break the chain: {bad}"
        );
        assert_eq!(bad["reason"], serde_json::json!("broken_link"), "{bad}");
        assert_eq!(bad["at_id"], serde_json::json!(first.id), "{bad}");

        assert_eq!(ok["rows"], serde_json::json!(2), "{ok}");
        assert_eq!(ok["legacy_rows"], serde_json::json!(0), "{ok}");
        assert_eq!(ok["head_hash"], serde_json::json!(second.row_hash), "{ok}");
        assert_eq!(ok["last_id"], serde_json::json!(second.id), "{ok}");
    }

    #[tokio::test]
    async fn live_verify_detects_deleted_last_row() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        record_event(&pool, "one", serde_json::json!({})).await;
        let second = record_event(&pool, "two", serde_json::json!({})).await;
        let third = record_event(&pool, "three", serde_json::json!({})).await;
        assert_eq!(verify_json(&app, &token).await["intact"], true);

        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(third.id)
            .execute(&pool)
            .await
            .unwrap();
        let bad = verify_json(&app, &token).await;
        assert_eq!(
            bad["intact"],
            serde_json::json!(false),
            "deleting the last row must be detected: {bad}"
        );
        assert_eq!(bad["reason"], serde_json::json!("truncated"), "{bad}");
        assert_eq!(bad["at_id"], serde_json::json!(third.id), "{bad}");
        assert_eq!(bad["rows"], serde_json::json!(2), "{bad}");
        assert_eq!(bad["last_id"], serde_json::json!(third.id), "{bad}");
        assert_eq!(bad["head_hash"], serde_json::json!(third.row_hash), "{bad}");
        let _ = second;
    }

    #[tokio::test]
    async fn live_verify_detects_all_rows_deleted() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;

        let empty = verify_json(&app, &token).await;
        assert_eq!(empty["intact"], serde_json::json!(true), "{empty}");

        record_event(&pool, "one", serde_json::json!({})).await;
        let second = record_event(&pool, "two", serde_json::json!({})).await;
        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("DELETE FROM audit_log")
            .execute(&pool)
            .await
            .unwrap();
        let bad = verify_json(&app, &token).await;
        assert_eq!(
            bad["intact"],
            serde_json::json!(false),
            "an emptied chain must not verify while the head says it had rows: {bad}"
        );
        assert_eq!(bad["reason"], serde_json::json!("truncated"), "{bad}");
        assert_eq!(bad["at_id"], serde_json::json!(second.id), "{bad}");
        assert_eq!(bad["rows"], serde_json::json!(0), "{bad}");

        assert_eq!(empty["rows"], serde_json::json!(0), "{empty}");
        assert_eq!(empty["legacy_rows"], serde_json::json!(0), "{empty}");
        assert_eq!(
            empty["head_hash"],
            serde_json::json!(crate::security::audit::GENESIS_HASH),
            "{empty}"
        );
        assert_eq!(empty["last_id"], serde_json::json!(0), "{empty}");
    }

    #[tokio::test]
    async fn live_verify_detects_deleted_middle_row() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        record_event(&pool, "one", serde_json::json!({})).await;
        let middle = record_event(&pool, "two", serde_json::json!({})).await;
        let last = record_event(&pool, "three", serde_json::json!({})).await;
        assert_eq!(verify_json(&app, &token).await["intact"], true);

        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(middle.id)
            .execute(&pool)
            .await
            .unwrap();
        let bad = verify_json(&app, &token).await;
        assert_eq!(bad["intact"], serde_json::json!(false), "{bad}");
        assert_eq!(bad["reason"], serde_json::json!("broken_link"), "{bad}");
        assert_eq!(bad["at_id"], serde_json::json!(last.id), "{bad}");
    }

    #[tokio::test]
    async fn live_verify_detects_downgraded_hash_version() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        record_event(&pool, "one", serde_json::json!({})).await;
        let second = record_event(&pool, "two", serde_json::json!({})).await;
        assert_eq!(verify_json(&app, &token).await["intact"], true);

        crate::db::disable_audit_log_mutation_trigger(&pool).await;
        sqlx::query("UPDATE audit_log SET hash_version = 1 WHERE id = $1")
            .bind(second.id)
            .execute(&pool)
            .await
            .unwrap();
        let bad = verify_json(&app, &token).await;
        assert_eq!(bad["intact"], serde_json::json!(false), "{bad}");
        assert_eq!(bad["reason"], serde_json::json!("bad_version"), "{bad}");
        assert_eq!(bad["at_id"], serde_json::json!(second.id), "{bad}");
    }

    #[tokio::test]
    async fn live_legacy_rows_then_new_rows_verify_after_migration() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = crate::db::connect(&url, 8).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .unwrap();
        apply_migrations_through_12(&pool).await;

        let legacy_one = entry(ActorType::System, "legacy", "vm.approve");
        let (_, legacy_hash_1) =
            insert_legacy_row(&pool, &legacy_one, crate::security::audit::GENESIS_HASH).await;
        let legacy_two = entry(ActorType::System, "legacy", "vm.revoke");
        let (legacy_last_id, legacy_hash_2) =
            insert_legacy_row(&pool, &legacy_two, &legacy_hash_1).await;
        assert_eq!(legacy_last_id, 2);

        crate::db::run_migrations(&pool)
            .await
            .expect("migrate to 0013");
        let (row_count, last_id, last_hash, legacy_last_id): (i64, i64, String, i64) =
            sqlx::query_as(
                "SELECT row_count, last_id, last_hash, legacy_last_id \
                 FROM audit_chain_head WHERE id = 1",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row_count, 2);
        assert_eq!(last_id, legacy_last_id);
        assert_eq!(last_hash, legacy_hash_2);
        assert_eq!(legacy_last_id, 2);

        let (app, token) = audit_app(&pool).await;
        let new_row = record_event(&pool, "after_migration", serde_json::json!({})).await;
        let ok = verify_json(&app, &token).await;
        assert_eq!(ok["intact"], serde_json::json!(true), "{ok}");
        assert_eq!(ok["rows"], serde_json::json!(3), "{ok}");
        assert_eq!(ok["legacy_rows"], serde_json::json!(2), "{ok}");
        assert_eq!(ok["last_id"], serde_json::json!(new_row.id), "{ok}");
        assert_eq!(ok["head_hash"], serde_json::json!(new_row.row_hash), "{ok}");
    }

    #[tokio::test]
    async fn live_verify_accepts_jsonb_normalized_details() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        let detail = serde_json::json!({
            "big": 1e16_f64,
            "negative": -123456789,
            "unicode": "café 中文 😀",
            "nested": {"float": 1e16_f64, "arr": [-1, "é"]}
        });
        let row = record_event(&pool, "tricky", detail).await;
        let ok = verify_json(&app, &token).await;
        assert_eq!(ok["intact"], serde_json::json!(true), "{ok}");
        assert_eq!(ok["rows"], serde_json::json!(1), "{ok}");
        assert_eq!(ok["head_hash"], serde_json::json!(row.row_hash), "{ok}");
    }

    #[tokio::test]
    async fn live_twenty_concurrent_appends_verify() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;

        let mut tasks = Vec::new();
        for i in 0..20 {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                let mut new = AuditNew::new(ActorType::System, "sweeper", "concurrent");
                new.detail = serde_json::json!({"n": i});
                record(&pool, new).await.unwrap()
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let ok = verify_json(&app, &token).await;
        assert_eq!(ok["intact"], serde_json::json!(true), "{ok}");
        assert_eq!(ok["rows"], serde_json::json!(20), "{ok}");
        assert_eq!(ok["legacy_rows"], serde_json::json!(0), "{ok}");
        assert_eq!(ok["last_id"], serde_json::json!(20), "{ok}");
    }

    #[tokio::test]
    async fn live_verify_during_appends_never_raises_a_false_alarm() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let pool = pool.clone();
            let done = done.clone();
            tokio::spawn(async move {
                for i in 0..20 {
                    let mut new = AuditNew::new(ActorType::System, "sweeper", "during_verify");
                    new.detail = serde_json::json!({"n": i});
                    record(&pool, new).await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                done.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        };

        let mut checks = 0;
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            let body = verify_json(&app, &token).await;
            assert_eq!(
                body["intact"],
                serde_json::json!(true),
                "verification raced an append: {body}"
            );
            checks += 1;
        }
        writer.await.unwrap();
        assert!(
            checks > 0,
            "verification must run while appends are in flight"
        );
        let final_report = verify_json(&app, &token).await;
        assert_eq!(final_report["intact"], true, "{final_report}");
        assert_eq!(
            final_report["rows"],
            serde_json::json!(20),
            "{final_report}"
        );
    }

    #[tokio::test]
    async fn live_deleting_a_vm_keeps_the_audit_chain_intact() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        let vm = crate::models::vm::create(
            &pool,
            crate::models::vm::VmNew::new("vm-to-delete", crate::models::WorkerArch::Amd64),
        )
        .await
        .unwrap();
        let mut new = entry(ActorType::User, "audit-admin", "vm_deleted");
        new.vm_id = Some(vm.id);
        new.action_name = Some("delete_vm".into());
        let row = record(&pool, new).await.unwrap();

        sqlx::query("UPDATE vms SET state = 'revoked' WHERE id = $1")
            .bind(vm.id)
            .execute(&pool)
            .await
            .unwrap();
        crate::models::vm::delete(&pool, vm.id).await.unwrap();

        let rows: (i64,) = sqlx::query_as("SELECT count(*) FROM audit_log WHERE vm_id = $1")
            .bind(vm.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows.0, 1, "audit history is kept when the VM is deleted");
        let ok = verify_json(&app, &token).await;
        assert_eq!(ok["intact"], serde_json::json!(true), "{ok}");
        assert_eq!(ok["rows"], serde_json::json!(1), "{ok}");
        assert_eq!(ok["last_id"], serde_json::json!(row.id), "{ok}");
    }

    #[tokio::test]
    async fn live_missing_head_falls_back_to_last_row_and_is_not_recreated() {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return;
        };
        let _guard = crate::db::LIVE_DB_GUARD.lock().await;
        let pool = fresh_live_db(&url).await;
        let (app, token) = audit_app(&pool).await;
        let first = record_event(&pool, "before_head_loss", serde_json::json!({})).await;
        sqlx::query("DELETE FROM audit_chain_head WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();

        let second = record_event(&pool, "after_head_loss_one", serde_json::json!({})).await;
        let third = record_event(&pool, "after_head_loss_two", serde_json::json!({})).await;
        assert_eq!(second.prev_hash, first.row_hash, "links to the last row");
        assert_eq!(
            third.prev_hash, second.row_hash,
            "consecutive appends stay chained"
        );

        let (heads,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_chain_head")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(heads, 0, "appends must not recreate the head row");

        let bad = verify_json(&app, &token).await;
        assert_eq!(bad["intact"], serde_json::json!(false), "{bad}");
        assert_eq!(bad["reason"], serde_json::json!("head_mismatch"), "{bad}");
    }
}
