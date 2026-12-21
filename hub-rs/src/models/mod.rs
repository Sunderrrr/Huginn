//! SQLx data layer: row models and queries for every table of the baseline
//! schema (17 tables), mirroring `app/models/*.py` and the query semantics of
//! `app/services/*.py`.
//!
//! This layer is deliberately business-logic-free: validation, authorization,
//! hashing and event fan-out belong to the service/route layers. What lives
//! here is row mapping, atomic SQL (claims, idempotent inserts, sweeps), and
//! the exact filtering/ordering semantics of the Python queries.
// Migration note: the data layer ships ahead of its consumers (WebAuthn
// ceremonies, OIDC/LDAP, route handlers still landing). Dead-code warnings
// for that surface are expected until everything is wired; the routes keep
// their own strict allow(dead_code) carve-out meanwhile.
#![allow(dead_code)]
#![allow(unused_imports)]

pub mod audit;
pub mod custom_action;
pub mod enrollment;
pub mod enums;
pub mod mcp_token;
pub mod scheduled_command;
pub mod setting;
pub mod tag;
pub mod task;
pub mod user;
pub mod vm;
pub mod webauthn;

pub use enums::{ActorType, ExecMode, TaskStatus, TaskType, UserRole, VMState, WorkerArch};

#[cfg(test)]
mod live_tests {
    //! End-to-end exercise of the data layer against a live PostgreSQL
    //! (skipped unless `HUGINN_TEST_DATABASE_URL` is set — `cargo test` stays
    //! green without a database).

    use chrono::{Duration, Utc};
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::db::{connect, run_migrations, LIVE_DB_GUARD};

    use super::enums::*;
    use super::{
        audit, custom_action, enrollment, mcp_token, scheduled_command, setting, tag, task, user,
        vm, webauthn,
    };

    async fn fresh_pool() -> Option<(PgPool, tokio::sync::MutexGuard<'static, ()>)> {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return None;
        };
        let guard = LIVE_DB_GUARD.lock().await;
        let pool = connect(&url, 4).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        run_migrations(&pool).await.expect("migrations");
        Some((pool, guard))
    }

    #[tokio::test]
    async fn data_layer_smoke() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let now = Utc::now();
        let k = Uuid::new_v4().simple().to_string()[..8].to_string();

        // --- settings ---------------------------------------------------
        let s = setting::upsert(
            &pool,
            setting::SettingValues {
                target_worker_version: "v1.4.0".into(),
                target_release_repo: "example/huginn".into(),
                allowed_release_domains: serde_json::json!(["github.com"]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(s.id, setting::SETTINGS_SINGLETON_ID);
        assert!(s.require_admin_mfa);
        let s = setting::upsert(
            &pool,
            setting::SettingValues {
                target_worker_version: "v1.5.0".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(s.target_worker_version, "v1.5.0"); // upsert replaced
        assert!(setting::get_settings_row(&pool).await.unwrap().is_some());

        // --- users + access ---------------------------------------------
        let admin = user::create(
            &pool,
            user::UserNew {
                username: format!("admin-{k}"),
                email: Some("a@b.c".into()),
                password_hash: Some("h1".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(user::count_admins(&pool).await.unwrap(), 1);
        assert!(user::get_by_username(&pool, &format!("admin-{k}"))
            .await
            .unwrap()
            .is_some());
        assert!(user::get_by_id(&pool, admin.id).await.unwrap().is_some());
        user::update_password(&pool, admin.id, Some("h2"))
            .await
            .unwrap()
            .unwrap();
        user::set_mfa(&pool, admin.id, "enc-secret", now)
            .await
            .unwrap()
            .unwrap();
        assert!(user::claim_totp_step(&pool, admin.id, 10).await.unwrap());
        assert!(!user::claim_totp_step(&pool, admin.id, 9).await.unwrap());
        user::touch_last_login(&pool, admin.id).await.unwrap();
        user::update(
            &pool,
            admin.id,
            user::UserPatch {
                role: Some(UserRole::Operator),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        user::disable_mfa(&pool, admin.id).await.unwrap();
        assert_eq!(user::list_users(&pool).await.unwrap().len(), 1);

        // --- VMs ---------------------------------------------------------
        let mut new = vm::VmNew::new(format!("vm-{k}"), WorkerArch::Amd64);
        new.hostname = Some(format!("host-{k}"));
        new.os_info = serde_json::json!({"os": "linux"});
        new.state = VMState::Pending;
        let v = vm::create(&pool, new).await.unwrap();
        assert!(vm::get_by_id(&pool, v.id).await.unwrap().is_some());
        assert!(vm::get_by_name(&pool, &format!("vm-{k}"))
            .await
            .unwrap()
            .is_some());
        assert!(vm::get_by_name_ci(&pool, &format!("VM-{k}"))
            .await
            .unwrap()
            .is_some());

        // set_exec_mode must fail before approval
        assert!(vm::set_exec_mode(&pool, v.id, ExecMode::Custom)
            .await
            .is_err());
        let v = vm::approve(&pool, v.id, Some(admin.id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(v.state, VMState::Active);
        assert!(v.approved_at.is_some());
        vm::set_exec_mode(&pool, v.id, ExecMode::Custom)
            .await
            .unwrap()
            .unwrap();
        vm::update_heartbeat(&pool, v.id, now).await.unwrap();
        // The engine state the worker reports (migrations/0009): the
        // dashboard shows it so an operator knows whether browser steps can
        // run on the node.
        let v = vm::update_browser_engine_state(&pool, v.id, Some("v0.2.5"), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(v.browser_engine_version.as_deref(), Some("v0.2.5"));
        assert!(v.browser_engine_reported_at.is_some());
        // A node without an engine reports an explicit null.
        let v = vm::update_browser_engine_state(&pool, v.id, None, now)
            .await
            .unwrap()
            .unwrap();
        assert!(v.browser_engine_version.is_none());
        assert!(v.browser_engine_reported_at.is_some());
        vm::update(
            &pool,
            v.id,
            vm::VmPatch {
                worker_version: Some("v1.4.0".into()),
                worker_secret_hash: Some("wh".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        user::replace_vm_access(&pool, admin.id, &[v.id])
            .await
            .unwrap();
        assert_eq!(
            user::vm_ids_for_user(&pool, admin.id).await.unwrap(),
            vec![v.id]
        );
        assert_eq!(
            user::user_ids_for_vm(&pool, v.id).await.unwrap(),
            vec![admin.id]
        );
        assert_eq!(
            vm::list_vms(
                &pool,
                vm::VmListFilter {
                    allowed_vm_ids: Some(vec![v.id]),
                    ..Default::default()
                }
            )
            .await
            .unwrap()
            .len(),
            1
        );
        assert!(vm::list_vms(
            &pool,
            vm::VmListFilter {
                allowed_vm_ids: Some(vec![]),
                ..Default::default()
            }
        )
        .await
        .unwrap()
        .is_empty());

        // --- tags --------------------------------------------------------
        let t1 = tag::create_tag(&pool, &format!("prod-{k}"), "#46d39a")
            .await
            .unwrap();
        let t2 = tag::create_tag(&pool, &format!("web-{k}"), "#123456")
            .await
            .unwrap();
        assert!(tag::create_tag(&pool, &format!("prod-{k}"), "#000000")
            .await
            .is_err());
        tag::set_vm_tags(&pool, v.id, &[t1.id, t2.id])
            .await
            .unwrap();
        assert_eq!(tag::tag_ids_for_vm(&pool, v.id).await.unwrap().len(), 2);
        assert_eq!(
            tag::vm_ids_for_tags(&pool, &[t1.id]).await.unwrap(),
            vec![v.id]
        );
        let by_vm = tag::load_tags_for_vms(&pool, &[v.id]).await.unwrap();
        assert_eq!(by_vm.get(&v.id).unwrap().len(), 2);
        tag::update_tag(
            &pool,
            t1.id,
            tag::TagPatch {
                color: Some("#654321".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(tag::list_tags(&pool).await.unwrap().len(), 2);

        // --- custom actions ----------------------------------------------
        let action = custom_action::create(
            &pool,
            custom_action::CustomActionNew {
                name: format!("restart-{k}"),
                description: "restart nginx".into(),
                commands: vec![vec!["systemctl".into(), "restart".into(), "nginx".into()]],
                created_by: Some("admin".into()),
                tag_ids: vec![t1.id],
            },
        )
        .await
        .unwrap();
        assert_eq!(
            action.command_argv()[0],
            vec!["systemctl", "restart", "nginx"]
        );
        assert_eq!(
            custom_action::tag_ids_for(&pool, action.id).await.unwrap(),
            vec![t1.id]
        );
        assert!(custom_action::vm_allowed(&pool, action.id, v.id)
            .await
            .unwrap());
        custom_action::update(
            &pool,
            action.id,
            custom_action::CustomActionPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // --- tasks -------------------------------------------------------
        vm::set_exec_mode(&pool, v.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let author = admin.id.to_string();
        let a1 = task::create_action_task(
            &pool,
            task::ActionTaskNew {
                vm_id: v.id,
                action_name: "status".into(),
                params: serde_json::json!({"x": "1"}),
                timeout_seconds: 60,
                created_by: author.clone(),
                idempotency_key: Some(format!("key-{k}")),
            },
        )
        .await
        .unwrap();
        // idempotent replay with the same content returns the same row
        let a2 = task::create_action_task(
            &pool,
            task::ActionTaskNew {
                vm_id: v.id,
                action_name: "status".into(),
                params: serde_json::json!({"x": "1"}),
                timeout_seconds: 60,
                created_by: author.clone(),
                idempotency_key: Some(format!("key-{k}")),
            },
        )
        .await
        .unwrap();
        assert_eq!(a1.id, a2.id);
        // the same key with different content is a conflict
        let conflict = task::create_action_task(
            &pool,
            task::ActionTaskNew {
                vm_id: v.id,
                action_name: "status".into(),
                params: serde_json::json!({}),
                timeout_seconds: 60,
                created_by: author.clone(),
                idempotency_key: Some(format!("key-{k}")),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&conflict, crate::db::DbError::Conflict(m) if m.contains("idempotency_key")),
            "{conflict:?}"
        );
        assert!(
            task::find_idempotent(&pool, v.id, &author, &format!("key-{k}"))
                .await
                .unwrap()
                .is_some()
        );

        let sweepable = task::create_action_task(
            &pool,
            task::ActionTaskNew {
                vm_id: v.id,
                action_name: "status".into(),
                params: serde_json::json!({}),
                timeout_seconds: 60,
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        task::create_command_task(
            &pool,
            task::CommandTaskNew {
                vm_id: v.id,
                command: "ls -la".into(),
                timeout_seconds: 30,
                created_by: author,
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        task::create_update_task(
            &pool,
            task::UpdateTaskNew {
                vm_id: v.id,
                target_version: "v1.5.0".into(),
                urls: serde_json::json!({"download_url": "https://github.com/x"}),
                created_by: "system".into(),
            },
        )
        .await
        .unwrap();
        task::create_uninstall_task(&pool, v.id, "system")
            .await
            .unwrap();
        assert!(task::has_inflight_update(&pool, v.id).await.unwrap());

        // claim: oldest pending first, status → dispatched
        let c1 = task::claim_next_task(&pool, v.id)
            .await
            .unwrap()
            .task
            .unwrap();
        assert_eq!(c1.status, TaskStatus::Dispatched);
        assert_eq!(c1.id, a1.id);
        let c2 = task::claim_next_task(&pool, v.id)
            .await
            .unwrap()
            .task
            .unwrap();
        assert_ne!(c2.id, c1.id);
        assert_eq!(c2.id, sweepable.id);

        // result: truncated outputs, idempotent on duplicates
        let done = task::submit_result(
            &pool,
            task::SubmitResult {
                task_id: c1.id,
                vm_id: v.id,
                status: TaskStatus::Succeeded,
                exit_code: Some(0),
                stdout: Some("x".repeat(5000)),
                stderr: None,
                error: None,
                output_cap_bytes: 1024,
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(done.changed, "first result changed the task state");
        let done = done.task;
        assert_eq!(done.status, TaskStatus::Succeeded);
        assert!(done
            .stdout
            .as_ref()
            .unwrap()
            .ends_with("\n[...truncated...]"));
        assert!(done.started_at.is_some() && done.finished_at.is_some());
        let again = task::submit_result(
            &pool,
            task::SubmitResult {
                task_id: c1.id,
                vm_id: v.id,
                status: TaskStatus::Failed,
                exit_code: Some(1),
                stdout: None,
                stderr: None,
                error: None,
                output_cap_bytes: 1024,
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!again.changed, "duplicate result did not change the task");
        let again = again.task;
        assert_eq!(
            again.status,
            TaskStatus::Succeeded,
            "duplicate result ignored"
        );
        // wrong VM → None
        let other = task::submit_result(
            &pool,
            task::SubmitResult {
                task_id: c1.id,
                vm_id: Uuid::new_v4(),
                status: TaskStatus::Failed,
                exit_code: None,
                stdout: None,
                stderr: None,
                error: None,
                output_cap_bytes: 1024,
            },
        )
        .await
        .unwrap();
        assert!(other.is_none());
        assert!(
            task::wait_for_terminal(&pool, c1.id, Duration::seconds(0).to_std().unwrap())
                .await
                .unwrap()
                .is_some()
        );

        // sweep: dispatched + stale → re-queue, then dead-letter past budget
        sqlx::query("UPDATE tasks SET dispatched_at = now() - interval '1 day' WHERE id = $1")
            .bind(c2.id)
            .execute(&pool)
            .await
            .unwrap();
        let sweep = task::sweep_timeouts(
            &pool,
            task::SweepConfig {
                grace_seconds: 60,
                dead_letter_retries: 1,
            },
        )
        .await
        .unwrap();
        assert_eq!(sweep.swept, 1);
        assert_eq!(sweep.requeued_vm_ids, vec![v.id]);
        let requeued = task::get_by_id(&pool, c2.id).await.unwrap().unwrap();
        assert_eq!(requeued.status, TaskStatus::Pending);
        assert_eq!(requeued.retries, 1);
        assert!(requeued.dispatched_at.is_none());
        // force it stale again, now over the retry budget → dead-letter
        sqlx::query(
            "UPDATE tasks SET status = 'dispatched'::task_status, \
             dispatched_at = now() - interval '1 day' WHERE id = $1",
        )
        .bind(c2.id)
        .execute(&pool)
        .await
        .unwrap();
        let sweep = task::sweep_timeouts(
            &pool,
            task::SweepConfig {
                grace_seconds: 60,
                dead_letter_retries: 1,
            },
        )
        .await
        .unwrap();
        assert_eq!(sweep.dead_lettered, vec![c2.id]);

        // --- enrollment ---------------------------------------------------
        let tok = enrollment::create_token(
            &pool,
            enrollment::EnrollmentTokenNew {
                token_hash: format!("eth-{k}"),
                label: "fleet".into(),
                created_by: admin.id,
                ttl_seconds: 3600,
                max_uses: 1,
                auto_approve: true,
                install_browser: false,
            },
        )
        .await
        .unwrap();
        assert!(tok.is_usable(now));
        assert_eq!(enrollment::list_tokens(&pool).await.unwrap().len(), 1);
        let out = enrollment::create_vm_on_enroll(
            &pool,
            &format!("eth-{k}"),
            enrollment::EnrollVmParams {
                name: format!("vm2-{k}"),
                hostname: None,
                ip_address: Some("10.0.0.2".into()),
                arch: WorkerArch::Arm64,
                os_info: serde_json::json!({"os": "linux"}),
                worker_version: Some("v1.4.0".into()),
                worker_secret_hash: "sh".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(out.vm.state, VMState::Active, "auto_approve → ACTIVE");
        assert_eq!(out.token.uses_count, 1);
        // one-time token is spent
        assert!(enrollment::consume_token(&pool, &format!("eth-{k}"))
            .await
            .unwrap()
            .is_none());
        enrollment::revoke_token(&pool, tok.id).await.unwrap();
        assert!(enrollment::get_by_token_hash(&pool, &format!("eth-{k}"))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some());

        // --- mcp tokens ----------------------------------------------------
        let mt = mcp_token::create(
            &pool,
            mcp_token::McpTokenNew {
                user_id: admin.id,
                token_hash: format!("mth-{k}"),
                name: "ci".into(),
                allowed_ip: Some("10.0.0.0/8".into()),
                expires_in_days: 90,
            },
        )
        .await
        .unwrap();
        assert!(
            mcp_token::get_candidate_by_token_hash(&pool, &format!("mth-{k}"), now)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            mcp_token::list_for_user(&pool, admin.id, true)
                .await
                .unwrap()
                .len(),
            1
        );
        mcp_token::touch_last_used(&pool, mt.id, now).await.unwrap();
        mcp_token::set_allowed_ip(&pool, mt.id, admin.id, None)
            .await
            .unwrap();
        assert!(mcp_token::revoke(&pool, mt.id, admin.id).await.unwrap());
        assert!(!mcp_token::revoke(&pool, mt.id, admin.id).await.unwrap());

        // --- webauthn + backup codes ---------------------------------------
        let ch = webauthn::create_challenge(
            &pool,
            &format!("chal-{k}"),
            Some(admin.id),
            "login",
            now + Duration::minutes(5),
        )
        .await
        .unwrap();
        assert!(
            webauthn::consume_challenge(&pool, &format!("chal-{k}"), "login")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            webauthn::consume_challenge(&pool, &format!("chal-{k}"), "login")
                .await
                .unwrap()
                .is_none(),
            "challenge is single-use"
        );
        assert_eq!(ch.purpose, "login");

        let cred = webauthn::create_credential(
            &pool,
            webauthn::CredentialNew {
                user_id: admin.id,
                name: "Touch ID".into(),
                credential_id: format!("cid-{k}"),
                public_key: vec![1, 2, 3],
                sign_count: 0,
                transports: Some(serde_json::json!(["internal"])),
                aaguid: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            webauthn::count_credentials(&pool, admin.id).await.unwrap(),
            1
        );
        assert!(
            webauthn::get_credential_by_credential_id(&pool, &format!("cid-{k}"))
                .await
                .unwrap()
                .is_some()
        );
        webauthn::update_credential_usage(&pool, cred.id, 5, now)
            .await
            .unwrap()
            .unwrap();
        webauthn::rename_credential(&pool, cred.id, "YubiKey")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            webauthn::list_credentials(&pool, admin.id)
                .await
                .unwrap()
                .len(),
            1
        );

        webauthn::replace_backup_codes(&pool, admin.id, &[format!("bh-{k}")])
            .await
            .unwrap();
        assert!(
            webauthn::consume_backup_code(&pool, admin.id, &format!("bh-{k}"))
                .await
                .unwrap()
        );
        assert!(
            !webauthn::consume_backup_code(&pool, admin.id, &format!("bh-{k}"))
                .await
                .unwrap()
        );
        webauthn::delete_backup_codes(&pool, admin.id)
            .await
            .unwrap();
        assert!(webauthn::delete_credential(&pool, cred.id, admin.id)
            .await
            .unwrap());
        assert_eq!(
            webauthn::delete_credentials_for_user(&pool, admin.id)
                .await
                .unwrap(),
            0
        );

        // --- audit chain ---------------------------------------------------
        let head0 = audit::chain_head(&pool).await.unwrap();
        assert_eq!(head0, audit::GENESIS_HASH);
        let mut entry = audit::AuditNew::new(ActorType::User, "admin", "vm.approve");
        entry.vm_id = Some(v.id);
        let row = audit::append_chained(&pool, entry).await.unwrap();
        assert_eq!(row.prev_hash, audit::GENESIS_HASH);
        assert_eq!(audit::chain_head(&pool).await.unwrap(), row.row_hash);
        let row2 = audit::append_chained(
            &pool,
            audit::AuditNew::new(ActorType::System, "sweeper", "task.sweep"),
        )
        .await
        .unwrap();
        assert_eq!(row2.prev_hash, row.row_hash);
        assert_eq!(audit::get_all_ordered(&pool).await.unwrap().len(), 2);
        assert_eq!(
            audit::list_filtered(&pool, Some(v.id), None, 10)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            audit::list_filtered(&pool, None, Some("task.sweep"), 10)
                .await
                .unwrap()
                .len(),
            1
        );

        // --- scheduled commands ---------------------------------------------
        let sched = scheduled_command::create(
            &pool,
            scheduled_command::ScheduledCommandNew {
                name: format!("nightly-{k}"),
                enabled: true,
                target_kind: "all_active".into(),
                target_vm_id: None,
                target_tag_id: None,
                task_kind: "action".into(),
                action_name: Some("reboot".into()),
                params: serde_json::json!({}),
                command: None,
                cron_expression: "0 3 * * *".into(),
                created_by: Some(admin.id),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            scheduled_command::list_enabled(&pool).await.unwrap().len(),
            1
        );
        scheduled_command::set_last_run_at(&pool, sched.id, now)
            .await
            .unwrap()
            .unwrap();
        scheduled_command::update(
            &pool,
            sched.id,
            scheduled_command::ScheduledCommandPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(scheduled_command::delete(&pool, sched.id).await.unwrap());

        // --- VM lifecycle: revoke + delete (dependents cleared) --------------
        let tasks_before = sqlx::query_as::<_, (i64,)>("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap()
            .0;
        assert!(tasks_before > 0);
        let revoked = vm::revoke(&pool, v.id).await.unwrap().unwrap();
        let v = revoked.vm;
        assert_eq!(v.state, VMState::Revoked);
        assert!(v.worker_secret_hash.is_none());
        assert!(vm::set_exec_mode(&pool, v.id, ExecMode::Whitelist)
            .await
            .is_err());
        vm::delete(&pool, v.id).await.unwrap();
        assert!(vm::get_by_id(&pool, v.id).await.unwrap().is_none());
        let tasks_after = sqlx::query_as::<_, (i64,)>("SELECT count(*) FROM tasks")
            .fetch_one(&pool)
            .await
            .unwrap()
            .0;
        assert_eq!(tasks_after, 0, "tasks of a deleted VM are removed");
        // delete of a non-revoked VM is refused
        let vm3 = vm::create(&pool, vm::VmNew::new(format!("vm3-{k}"), WorkerArch::Amd64))
            .await
            .unwrap();
        assert!(vm::delete(&pool, vm3.id).await.is_err());

        // --- offline sweep ---------------------------------------------------
        let mut vm4 = vm::VmNew::new(format!("vm4-{k}"), WorkerArch::Amd64);
        vm4.state = VMState::Active;
        let vm4 = vm::create(&pool, vm4).await.unwrap();
        sqlx::query("UPDATE vms SET last_heartbeat_at = now() - interval '1 hour' WHERE id = $1")
            .bind(vm4.id)
            .execute(&pool)
            .await
            .unwrap();
        let gone = vm::sweep_offline_vms(&pool, 120).await.unwrap();
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].state, VMState::Offline);

        // --- cleanup --------------------------------------------------------
        tag::delete_tag(&pool, t1.id).await.unwrap();
        custom_action::remove(&pool, action.id).await.unwrap();
    }

    #[tokio::test]
    async fn mcp_tokens_have_credential_epoch_and_expiry_columns() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let (columns,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' \
             AND ((table_name = 'users' AND column_name = 'credential_epoch') \
               OR (table_name = 'mcp_tokens' AND column_name IN ('credential_epoch', 'expires_at')))",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            columns, 3,
            "migration 0011 adds users.credential_epoch, mcp_tokens.credential_epoch and expires_at"
        );
    }

    #[tokio::test]
    async fn mcp_tokens_have_a_rate_profile_defaulting_to_agent() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let user = user::create(
            &pool,
            user::UserNew {
                username: "profile-owner".into(),
                password_hash: Some("test-hash".into()),
                role: UserRole::Operator,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let token = mcp_token::create(
            &pool,
            mcp_token::McpTokenNew {
                user_id: user.id,
                token_hash: "test-token-hash".into(),
                name: "legacy".into(),
                allowed_ip: None,
                expires_in_days: 90,
            },
        )
        .await
        .unwrap();
        assert_eq!(token.rate_profile, mcp_token::RateProfile::Agent);
        let invalid = sqlx::query("UPDATE mcp_tokens SET rate_profile = 'nope' WHERE id = $1")
            .bind(token.id)
            .execute(&pool)
            .await;
        assert!(invalid.is_err(), "CHECK rejects unknown profiles");
    }

    #[tokio::test]
    async fn set_state_never_leaves_revoked() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut new = vm::VmNew::new("worker-revoked", WorkerArch::Amd64);
        new.state = VMState::Offline;
        let created = vm::create(&pool, new).await.unwrap();
        let revoked = vm::revoke(&pool, created.id).await.unwrap().unwrap();
        assert_eq!(revoked.vm.state, VMState::Revoked);

        vm::set_state(&pool, created.id, VMState::Active)
            .await
            .unwrap();
        let after = vm::get_by_id(&pool, created.id).await.unwrap().unwrap();
        assert_eq!(after.state, VMState::Revoked);
    }

    #[tokio::test]
    async fn mark_recovered_does_not_override_a_revocation() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut new = vm::VmNew::new("worker-offline", WorkerArch::Amd64);
        new.state = VMState::Offline;
        let seen = vm::create(&pool, new).await.unwrap();
        assert_eq!(seen.state, VMState::Offline);

        vm::revoke(&pool, seen.id).await.unwrap().unwrap();
        let recovered = vm::mark_recovered(&pool, seen.id).await.unwrap();
        assert!(recovered.is_none());
        let after = vm::get_by_id(&pool, seen.id).await.unwrap().unwrap();
        assert_eq!(after.state, VMState::Revoked);
    }

    #[tokio::test]
    async fn mark_recovered_refreshes_the_heartbeat_for_the_sweep() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut new = vm::VmNew::new("worker-stale-offline", WorkerArch::Amd64);
        new.state = VMState::Offline;
        let created = vm::create(&pool, new).await.unwrap();
        sqlx::query("UPDATE vms SET last_heartbeat_at = now() - interval '1 hour' WHERE id = $1")
            .bind(created.id)
            .execute(&pool)
            .await
            .unwrap();

        let recovered = vm::mark_recovered(&pool, created.id)
            .await
            .unwrap()
            .expect("offline VM recovers");
        assert_eq!(recovered.state, VMState::Active);
        assert!(recovered.last_heartbeat_at.is_some());

        let swept = vm::sweep_offline_vms(&pool, 120).await.unwrap();
        assert!(
            swept.is_empty(),
            "a VM that just recovered must not be swept offline again"
        );
        let after = vm::get_by_id(&pool, created.id).await.unwrap().unwrap();
        assert_eq!(after.state, VMState::Active);
    }

    #[tokio::test]
    async fn revoke_cancels_only_the_vm_pending_tasks() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let mut new1 = vm::VmNew::new("worker-1", WorkerArch::Amd64);
        new1.state = VMState::Active;
        let vm1 = vm::create(&pool, new1).await.unwrap();
        let mut new2 = vm::VmNew::new("worker-2", WorkerArch::Amd64);
        new2.state = VMState::Active;
        let vm2 = vm::create(&pool, new2).await.unwrap();
        vm::set_exec_mode(&pool, vm1.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        vm::set_exec_mode(&pool, vm2.id, ExecMode::Unrestricted)
            .await
            .unwrap();

        async fn make_pending(pool: &PgPool, vm_id: Uuid) -> task::Task {
            task::create_command_task(
                pool,
                task::CommandTaskNew {
                    vm_id,
                    command: "echo hi".into(),
                    timeout_seconds: 30,
                    created_by: "system".into(),
                    idempotency_key: None,
                },
            )
            .await
            .unwrap()
        }

        // One task on vm1 that is already dispatched and one that finished
        // before the revocation.
        make_pending(&pool, vm1.id).await;
        let dispatched = task::claim_next_task(&pool, vm1.id)
            .await
            .unwrap()
            .task
            .unwrap();
        make_pending(&pool, vm1.id).await;
        let finished = task::claim_next_task(&pool, vm1.id)
            .await
            .unwrap()
            .task
            .unwrap();
        task::submit_result(
            &pool,
            task::SubmitResult {
                task_id: finished.id,
                vm_id: vm1.id,
                status: TaskStatus::Succeeded,
                exit_code: Some(0),
                stdout: None,
                stderr: None,
                error: None,
                output_cap_bytes: 1024,
            },
        )
        .await
        .unwrap()
        .unwrap();
        let pending1 = make_pending(&pool, vm1.id).await;
        let pending2 = make_pending(&pool, vm1.id).await;
        let other_pending = make_pending(&pool, vm2.id).await;

        vm::revoke(&pool, vm1.id).await.unwrap().unwrap();

        for id in [pending1.id, pending2.id] {
            let t = task::get_by_id(&pool, id).await.unwrap().unwrap();
            assert_eq!(t.status, TaskStatus::Cancelled, "pending task {id}");
            assert!(t.finished_at.is_some(), "finished_at is set for {id}");
            assert_eq!(t.finished_at, Some(t.updated_at));
            assert_eq!(
                t.error.as_deref(),
                Some("VM revoked before the task started")
            );
        }
        let dispatched = task::get_by_id(&pool, dispatched.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dispatched.status, TaskStatus::Dispatched);
        assert!(dispatched.error.is_none());
        let finished = task::get_by_id(&pool, finished.id).await.unwrap().unwrap();
        assert_eq!(finished.status, TaskStatus::Succeeded);
        assert!(finished.error.is_none());
        let other = task::get_by_id(&pool, other_pending.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(other.status, TaskStatus::Pending);
        assert!(other.finished_at.is_none());
        assert!(other.error.is_none());
    }

    #[tokio::test]
    async fn submit_result_reports_real_transitions_only() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = vm::create(&pool, vm::VmNew::new("worker-result", WorkerArch::Amd64))
            .await
            .unwrap();
        let created = task::create_uninstall_task(&pool, vm.id, "system")
            .await
            .unwrap();
        let failed = task::SubmitResult {
            task_id: created.id,
            vm_id: vm.id,
            status: TaskStatus::Failed,
            exit_code: Some(1),
            stdout: None,
            stderr: None,
            error: Some("boom".into()),
            output_cap_bytes: 1024,
        };
        let first = task::submit_result(&pool, failed.clone())
            .await
            .unwrap()
            .unwrap();
        assert!(first.changed, "first result must report a state change");
        assert_eq!(first.task.status, TaskStatus::Failed);

        let replay = task::submit_result(&pool, failed).await.unwrap().unwrap();
        assert!(!replay.changed, "replayed result must report no change");
        assert_eq!(
            serde_json::to_value(&replay.task).unwrap(),
            serde_json::to_value(&first.task).unwrap(),
            "replayed result must return the row unchanged"
        );

        let foreign = task::submit_result(
            &pool,
            task::SubmitResult {
                task_id: created.id,
                vm_id: Uuid::new_v4(),
                status: TaskStatus::Failed,
                exit_code: None,
                stdout: None,
                stderr: None,
                error: None,
                output_cap_bytes: 1024,
            },
        )
        .await
        .unwrap();
        assert!(foreign.is_none(), "a task of another VM must be invisible");
    }
}

#[cfg(test)]
mod claim_reauthorize_tests {
    //! Claim-time re-authorization against a live PostgreSQL (skipped unless
    //! `HUGINN_TEST_DATABASE_URL` is set).

    use serde_json::json;
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::db::{connect, run_migrations, LIVE_DB_GUARD};

    use super::enums::*;
    use super::task::{
        ActionTaskNew, BrowserInstallTaskNew, BrowserTaskNew, CommandTaskNew, TaskNew,
        UpdateTaskNew,
    };
    use super::{custom_action, scheduled_command, tag, task, user, vm};

    async fn fresh_pool() -> Option<(PgPool, tokio::sync::MutexGuard<'static, ()>)> {
        let Ok(url) = std::env::var("HUGINN_TEST_DATABASE_URL") else {
            eprintln!("skipped: HUGINN_TEST_DATABASE_URL not set");
            return None;
        };
        let guard = LIVE_DB_GUARD.lock().await;
        let pool = connect(&url, 8).await.expect("connect");
        sqlx::query("DROP SCHEMA public CASCADE")
            .execute(&pool)
            .await
            .expect("drop schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("create schema");
        run_migrations(&pool).await.expect("migrations");
        Some((pool, guard))
    }

    async fn active_vm(pool: &PgPool, name: &str) -> vm::VM {
        let created = vm::create(pool, vm::VmNew::new(name, WorkerArch::Amd64))
            .await
            .unwrap();
        vm::approve(pool, created.id, None).await.unwrap().unwrap()
    }

    async fn make_older(pool: &PgPool, id: Uuid) {
        sqlx::query("UPDATE tasks SET created_at = now() - interval '1 minute' WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn action_task(pool: &PgPool, vm_id: Uuid, action: &str, created_by: &str) -> task::Task {
        task::create_action_task(
            pool,
            ActionTaskNew {
                vm_id,
                action_name: action.to_owned(),
                params: json!({}),
                timeout_seconds: 60,
                created_by: created_by.to_owned(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap()
    }

    async fn command_task(
        pool: &PgPool,
        vm_id: Uuid,
        command: &str,
        created_by: &str,
    ) -> task::Task {
        task::create_command_task(
            pool,
            CommandTaskNew {
                vm_id,
                command: command.to_owned(),
                timeout_seconds: 60,
                created_by: created_by.to_owned(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap()
    }

    async fn browser_task(pool: &PgPool, vm_id: Uuid, created_by: &str) -> task::Task {
        task::create_browser_task(
            pool,
            BrowserTaskNew {
                vm_id,
                steps: json!([{"action": "get_text"}]),
                timeout_seconds: 60,
                created_by: created_by.to_owned(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap()
    }

    async fn browser_install_task(pool: &PgPool, vm_id: Uuid, created_by: &str) -> task::Task {
        task::create_browser_install_task(
            pool,
            BrowserInstallTaskNew {
                vm_id,
                version: "v0.2.4".into(),
                sha256: json!({"amd64": "a".repeat(64)}),
                created_by: created_by.to_owned(),
            },
        )
        .await
        .unwrap()
    }

    async fn custom_action_on_vm(
        pool: &PgPool,
        vm_id: Uuid,
        name: &str,
    ) -> custom_action::CustomAction {
        let tag = tag::create_tag(pool, &format!("{name}-tag"), "#46d39a")
            .await
            .unwrap();
        tag::set_vm_tags(pool, vm_id, &[tag.id]).await.unwrap();
        custom_action::create(
            pool,
            custom_action::CustomActionNew {
                name: name.to_owned(),
                description: String::new(),
                commands: vec![vec!["echo".into(), "hello".into()]],
                created_by: Some("admin".into()),
                tag_ids: vec![tag.id],
            },
        )
        .await
        .unwrap()
    }

    async fn custom_task(
        pool: &PgPool,
        vm_id: Uuid,
        action: &custom_action::CustomAction,
        created_by: &str,
    ) -> task::Task {
        task::insert_idempotent(
            pool,
            TaskNew {
                vm_id,
                task_type: TaskType::Action,
                action_name: Some(action.name.clone()),
                payload: json!({
                    "action": action.name,
                    "commands": action.commands,
                    "timeout": 60,
                }),
                created_by: created_by.to_owned(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    async fn new_schedule(
        pool: &PgPool,
        name: &str,
        task_kind: &str,
        action_name: Option<&str>,
        params: serde_json::Value,
        command: Option<&str>,
        target_kind: &str,
        target_vm_id: Option<Uuid>,
        target_tag_id: Option<Uuid>,
    ) -> scheduled_command::ScheduledCommand {
        scheduled_command::create(
            pool,
            scheduled_command::ScheduledCommandNew {
                name: name.into(),
                enabled: true,
                target_kind: target_kind.into(),
                target_vm_id,
                target_tag_id,
                task_kind: task_kind.into(),
                action_name: action_name.map(str::to_owned),
                params,
                command: command.map(str::to_owned),
                cron_expression: "0 3 * * *".into(),
                created_by: None,
            },
        )
        .await
        .unwrap()
    }

    async fn operator_with_access(pool: &PgPool, name: &str, vm_id: Uuid) -> user::User {
        let user = user::create(
            pool,
            user::UserNew {
                username: name.into(),
                password_hash: Some("h".into()),
                role: UserRole::Operator,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        user::replace_vm_access(pool, user.id, &[vm_id])
            .await
            .unwrap();
        user
    }

    async fn admin_user(pool: &PgPool, name: &str) -> user::User {
        user::create(
            pool,
            user::UserNew {
                username: name.into(),
                password_hash: Some("h".into()),
                role: UserRole::Admin,
                is_active: true,
                ..Default::default()
            },
        )
        .await
        .unwrap()
    }

    async fn assert_cancelled_then_valid(
        pool: &PgPool,
        vm_id: Uuid,
        refused_id: Uuid,
        valid_id: Uuid,
    ) -> task::ClaimResult {
        let outcome = task::claim_next_task(pool, vm_id).await.unwrap();
        assert_eq!(
            outcome.task.as_ref().map(|t| t.id),
            Some(valid_id),
            "the valid task behind the refused one must be handed out"
        );
        assert_eq!(outcome.cancelled.len(), 1, "exactly one task refused");
        assert_eq!(outcome.cancelled[0].id, refused_id);
        assert!(!outcome.cancelled[0].reason.is_empty());

        let refused = task::get_by_id(pool, refused_id).await.unwrap().unwrap();
        assert_eq!(refused.status, TaskStatus::Cancelled);
        let expected_error = format!("cancelled: {}", outcome.cancelled[0].reason);
        assert_eq!(refused.error.as_deref(), Some(expected_error.as_str()));
        assert!(refused.finished_at.is_some());
        assert!(refused.updated_at >= refused.finished_at.unwrap());

        let valid = task::get_by_id(pool, valid_id).await.unwrap().unwrap();
        assert_eq!(valid.status, TaskStatus::Dispatched);
        assert_eq!(
            outcome.task.as_ref().unwrap().status,
            TaskStatus::Dispatched
        );
        outcome
    }

    async fn assert_claimed(pool: &PgPool, vm_id: Uuid, expected_id: Uuid) {
        let outcome = task::claim_next_task(pool, vm_id).await.unwrap();
        assert!(outcome.cancelled.is_empty(), "no task should be refused");
        assert_eq!(outcome.task.map(|t| t.id), Some(expected_id));
    }

    #[tokio::test]
    async fn lowered_exec_mode_cancels_queued_command_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-exec").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let refused = command_task(&pool, vm.id, "id", "system").await;
        make_older(&pool, refused.id).await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Whitelist)
            .await
            .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn disabled_browser_cancels_queued_browser_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-browser").await;
        vm::set_browser_enabled(&pool, vm.id, true).await.unwrap();
        let refused = browser_task(&pool, vm.id, "system").await;
        make_older(&pool, refused.id).await;
        vm::set_browser_enabled(&pool, vm.id, false).await.unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn disabled_custom_action_cancels_queued_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-custom-disabled").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Custom)
            .await
            .unwrap();
        let action = custom_action_on_vm(&pool, vm.id, "restart-nginx").await;
        let refused = custom_task(&pool, vm.id, &action, "system").await;
        make_older(&pool, refused.id).await;
        custom_action::update(
            &pool,
            action.id,
            custom_action::CustomActionPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn modified_custom_action_cancels_queued_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-custom-modified").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Custom)
            .await
            .unwrap();
        let action = custom_action_on_vm(&pool, vm.id, "restart-nginx").await;
        let refused = custom_task(&pool, vm.id, &action, "system").await;
        make_older(&pool, refused.id).await;
        custom_action::update(
            &pool,
            action.id,
            custom_action::CustomActionPatch {
                commands: Some(vec![vec!["echo".into(), "changed".into()]]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn removed_tag_cancels_queued_custom_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-custom-tag").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Custom)
            .await
            .unwrap();
        let action = custom_action_on_vm(&pool, vm.id, "restart-nginx").await;
        let refused = custom_task(&pool, vm.id, &action, "system").await;
        make_older(&pool, refused.id).await;
        tag::set_vm_tags(&pool, vm.id, &[]).await.unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn disabled_author_cancels_queued_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-author-disabled").await;
        let operator = operator_with_access(&pool, "alice", vm.id).await;
        let refused = action_task(&pool, vm.id, "status", &operator.id.to_string()).await;
        make_older(&pool, refused.id).await;
        user::update(
            &pool,
            operator.id,
            user::UserPatch {
                is_active: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn downgraded_author_cancels_queued_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-author-readonly").await;
        let operator = operator_with_access(&pool, "alice", vm.id).await;
        let refused = action_task(&pool, vm.id, "status", &operator.id.to_string()).await;
        make_older(&pool, refused.id).await;
        user::update(
            &pool,
            operator.id,
            user::UserPatch {
                role: Some(UserRole::Readonly),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn removed_vm_access_cancels_queued_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-author-access").await;
        let operator = operator_with_access(&pool, "alice", vm.id).await;
        let refused = action_task(&pool, vm.id, "status", &operator.id.to_string()).await;
        make_older(&pool, refused.id).await;
        user::replace_vm_access(&pool, operator.id, &[])
            .await
            .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn disabled_schedule_cancels_queued_task_and_gives_the_next_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule").await;
        let schedule = scheduled_command::create(
            &pool,
            scheduled_command::ScheduledCommandNew {
                name: "nightly".into(),
                enabled: true,
                target_kind: "vm".into(),
                target_vm_id: Some(vm.id),
                target_tag_id: None,
                task_kind: "action".into(),
                action_name: Some("status".into()),
                params: json!({}),
                command: None,
                cron_expression: "0 3 * * *".into(),
                created_by: None,
            },
        )
        .await
        .unwrap();
        let author = format!("schedule:{}", schedule.id);
        let refused = action_task(&pool, vm.id, "status", &author).await;
        make_older(&pool, refused.id).await;
        scheduled_command::update(
            &pool,
            schedule.id,
            scheduled_command::ScheduledCommandPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn revoked_vm_gets_nothing_and_nothing_is_modified() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-revoked").await;
        let pending = action_task(&pool, vm.id, "status", "system").await;
        vm::set_state(&pool, vm.id, VMState::Revoked).await.unwrap();
        let outcome = task::claim_next_task(&pool, vm.id).await.unwrap();
        assert!(outcome.task.is_none());
        assert!(outcome.cancelled.is_empty());
        let row = task::get_by_id(&pool, pending.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Pending);
        assert!(row.error.is_none());
        assert!(row.finished_at.is_none());
        assert_eq!(row.retries, 0);
    }

    #[tokio::test]
    async fn missing_vm_gets_nothing() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let outcome = task::claim_next_task(&pool, Uuid::new_v4()).await.unwrap();
        assert!(outcome.task.is_none());
        assert!(outcome.cancelled.is_empty());
    }

    #[tokio::test]
    async fn every_task_type_is_claimed_when_authorized() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-positive").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let operator = operator_with_access(&pool, "alice", vm.id).await;
        let admin = admin_user(&pool, "root").await;

        let t = command_task(&pool, vm.id, "ls", "system").await;
        assert_claimed(&pool, vm.id, t.id).await;

        let t = action_task(&pool, vm.id, "status", &operator.id.to_string()).await;
        assert_claimed(&pool, vm.id, t.id).await;

        let action = custom_action_on_vm(&pool, vm.id, "custom-ok").await;
        let t = custom_task(&pool, vm.id, &action, "system").await;
        assert_claimed(&pool, vm.id, t.id).await;

        vm::set_browser_enabled(&pool, vm.id, true).await.unwrap();
        let t = browser_task(&pool, vm.id, &operator.id.to_string()).await;
        assert_claimed(&pool, vm.id, t.id).await;

        let t = browser_install_task(&pool, vm.id, &admin.id.to_string()).await;
        assert_claimed(&pool, vm.id, t.id).await;

        let t = task::create_update_task(
            &pool,
            UpdateTaskNew {
                vm_id: vm.id,
                target_version: "v1.0.0".into(),
                urls: json!({"download_url": "https://example.com/worker"}),
                created_by: "system".into(),
            },
        )
        .await
        .unwrap();
        assert_claimed(&pool, vm.id, t.id).await;

        let t = task::create_uninstall_task(&pool, vm.id, admin.id.to_string())
            .await
            .unwrap();
        assert_claimed(&pool, vm.id, t.id).await;
    }

    #[tokio::test]
    async fn every_internal_author_is_accepted() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let expected = [
            "hermes",
            "system",
            "system:auto-enroll",
            "system:auto-approve",
            "system:post-approve",
            "auto-update",
        ];
        assert_eq!(task::INTERNAL_TASK_AUTHORS, &expected);
        let vm = active_vm(&pool, "vm-internal").await;
        for author in expected {
            let t = action_task(&pool, vm.id, "status", author).await;
            assert_claimed(&pool, vm.id, t.id).await;
        }
    }

    #[tokio::test]
    async fn enabled_schedule_author_is_accepted() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-ok").await;
        let schedule = scheduled_command::create(
            &pool,
            scheduled_command::ScheduledCommandNew {
                name: "nightly-ok".into(),
                enabled: true,
                target_kind: "vm".into(),
                target_vm_id: Some(vm.id),
                target_tag_id: None,
                task_kind: "action".into(),
                action_name: Some("status".into()),
                params: json!({}),
                command: None,
                cron_expression: "0 3 * * *".into(),
                created_by: None,
            },
        )
        .await
        .unwrap();
        let t = action_task(&pool, vm.id, "status", &format!("schedule:{}", schedule.id)).await;
        assert_claimed(&pool, vm.id, t.id).await;
    }

    #[tokio::test]
    async fn modified_schedule_command_cancels_queued_task_with_schedule_changed() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-cmd").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let schedule = new_schedule(
            &pool,
            "nightly-cmd",
            "command",
            None,
            json!({}),
            Some("ls"),
            "vm",
            Some(vm.id),
            None,
        )
        .await;
        let author = format!("schedule:{}", schedule.id);
        let refused = command_task(&pool, vm.id, "ls", &author).await;
        make_older(&pool, refused.id).await;
        scheduled_command::update(
            &pool,
            schedule.id,
            scheduled_command::ScheduledCommandPatch {
                command: Some("rm -rf /".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
        assert_eq!(outcome.cancelled[0].reason, "schedule changed");
    }

    #[tokio::test]
    async fn modified_schedule_action_cancels_queued_task_with_schedule_changed() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-action").await;
        let schedule = new_schedule(
            &pool,
            "nightly-action",
            "action",
            Some("status"),
            json!({}),
            None,
            "vm",
            Some(vm.id),
            None,
        )
        .await;
        let author = format!("schedule:{}", schedule.id);
        let refused = action_task(&pool, vm.id, "status", &author).await;
        make_older(&pool, refused.id).await;
        scheduled_command::update(
            &pool,
            schedule.id,
            scheduled_command::ScheduledCommandPatch {
                action_name: Some("metrics".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
        assert_eq!(outcome.cancelled[0].reason, "schedule changed");
    }

    #[tokio::test]
    async fn modified_schedule_params_cancels_queued_task_with_schedule_changed() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-params").await;
        let schedule = new_schedule(
            &pool,
            "nightly-restart",
            "action",
            Some("restart_service"),
            json!({"service": "nginx"}),
            None,
            "vm",
            Some(vm.id),
            None,
        )
        .await;
        let author = format!("schedule:{}", schedule.id);
        let refused = task::create_action_task(
            &pool,
            ActionTaskNew {
                vm_id: vm.id,
                action_name: "restart_service".into(),
                params: json!({"service": "nginx"}),
                timeout_seconds: 60,
                created_by: author,
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        make_older(&pool, refused.id).await;
        scheduled_command::update(
            &pool,
            schedule.id,
            scheduled_command::ScheduledCommandPatch {
                params: Some(json!({"service": "apache"})),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
        assert_eq!(outcome.cancelled[0].reason, "schedule changed");
    }

    #[tokio::test]
    async fn retargeted_schedule_vm_cancels_queued_task_as_no_longer_targeted() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-target").await;
        let other = active_vm(&pool, "vm-schedule-target-other").await;
        let schedule = new_schedule(
            &pool,
            "nightly-target",
            "action",
            Some("status"),
            json!({}),
            None,
            "vm",
            Some(vm.id),
            None,
        )
        .await;
        let author = format!("schedule:{}", schedule.id);
        let refused = action_task(&pool, vm.id, "status", &author).await;
        make_older(&pool, refused.id).await;
        scheduled_command::update(
            &pool,
            schedule.id,
            scheduled_command::ScheduledCommandPatch {
                target_vm_id: Some(other.id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
        assert_eq!(
            outcome.cancelled[0].reason,
            "schedule no longer targets this VM"
        );
    }

    #[tokio::test]
    async fn schedule_tag_change_cancels_queued_task_as_no_longer_targeted() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-tag-removed").await;
        let tag = tag::create_tag(&pool, "sched-target", "#46d39a")
            .await
            .unwrap();
        tag::set_vm_tags(&pool, vm.id, &[tag.id]).await.unwrap();
        let schedule = new_schedule(
            &pool,
            "nightly-tag",
            "action",
            Some("status"),
            json!({}),
            None,
            "tag",
            None,
            Some(tag.id),
        )
        .await;
        let author = format!("schedule:{}", schedule.id);
        let refused = action_task(&pool, vm.id, "status", &author).await;
        make_older(&pool, refused.id).await;
        tag::set_vm_tags(&pool, vm.id, &[]).await.unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
        assert_eq!(
            outcome.cancelled[0].reason,
            "schedule no longer targets this VM"
        );
    }

    #[tokio::test]
    async fn schedule_tag_retarget_cancels_queued_task_as_no_longer_targeted() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-tag-retarget").await;
        let tag = tag::create_tag(&pool, "sched-old", "#46d39a")
            .await
            .unwrap();
        let other_tag = tag::create_tag(&pool, "sched-new", "#46d39a")
            .await
            .unwrap();
        tag::set_vm_tags(&pool, vm.id, &[tag.id]).await.unwrap();
        let schedule = new_schedule(
            &pool,
            "nightly-tag-retarget",
            "action",
            Some("status"),
            json!({}),
            None,
            "tag",
            None,
            Some(tag.id),
        )
        .await;
        let author = format!("schedule:{}", schedule.id);
        let refused = action_task(&pool, vm.id, "status", &author).await;
        make_older(&pool, refused.id).await;
        scheduled_command::update(
            &pool,
            schedule.id,
            scheduled_command::ScheduledCommandPatch {
                target_tag_id: Some(other_tag.id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
        assert_eq!(
            outcome.cancelled[0].reason,
            "schedule no longer targets this VM"
        );
    }

    #[tokio::test]
    async fn schedule_name_and_cron_changes_do_not_cancel_queued_tasks() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-renamed").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let action_schedule = new_schedule(
            &pool,
            "nightly-action-old-name",
            "action",
            Some("status"),
            json!({}),
            None,
            "vm",
            Some(vm.id),
            None,
        )
        .await;
        let action_task = action_task(
            &pool,
            vm.id,
            "status",
            &format!("schedule:{}", action_schedule.id),
        )
        .await;
        scheduled_command::update(
            &pool,
            action_schedule.id,
            scheduled_command::ScheduledCommandPatch {
                name: Some("nightly-action-new-name".into()),
                cron_expression: Some("5 4 * * *".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_claimed(&pool, vm.id, action_task.id).await;

        let command_schedule = new_schedule(
            &pool,
            "nightly-cmd-old-name",
            "command",
            None,
            json!({}),
            Some("ls"),
            "vm",
            Some(vm.id),
            None,
        )
        .await;
        let command_task = command_task(
            &pool,
            vm.id,
            "ls",
            &format!("schedule:{}", command_schedule.id),
        )
        .await;
        scheduled_command::update(
            &pool,
            command_schedule.id,
            scheduled_command::ScheduledCommandPatch {
                name: Some("nightly-cmd-new-name".into()),
                cron_expression: Some("5 4 * * *".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_claimed(&pool, vm.id, command_task.id).await;
    }

    #[tokio::test]
    async fn schedule_params_absence_empty_and_null_are_equivalent() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-schedule-params-null").await;
        let schedule = new_schedule(
            &pool,
            "nightly-null-params",
            "action",
            Some("status"),
            json!(null),
            None,
            "all_active",
            None,
            None,
        )
        .await;
        let author = format!("schedule:{}", schedule.id);
        let cases = [
            json!({"action": "status", "timeout": 60}),
            json!({"action": "status", "params": {}, "timeout": 60}),
            json!({"action": "status", "params": null, "timeout": 60}),
        ];
        for payload in cases {
            let t = task::insert_idempotent(
                &pool,
                TaskNew {
                    vm_id: vm.id,
                    task_type: TaskType::Action,
                    action_name: Some("status".into()),
                    payload,
                    created_by: author.clone(),
                    idempotency_key: None,
                },
            )
            .await
            .unwrap();
            assert_claimed(&pool, vm.id, t.id).await;
        }
    }

    #[tokio::test]
    async fn claim_cancels_at_most_fifty_tasks_and_reports_more() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-claim-batch").await;
        for i in 0..120 {
            command_task(&pool, vm.id, &format!("id {i}"), "system").await;
        }
        sqlx::query("UPDATE tasks SET created_at = now() - interval '1 hour'")
            .execute(&pool)
            .await
            .unwrap();
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = task::claim_next_task(&pool, vm.id).await.unwrap();
        assert_eq!(outcome.cancelled.len(), 50);
        assert!(outcome.task.is_none());
        assert!(outcome.more, "more pending tasks remain to be checked");
        for cancelled in &outcome.cancelled {
            assert_eq!(cancelled.reason, "exec_mode is not unrestricted");
        }
        let still_pending = task::get_by_id(&pool, valid.id).await.unwrap().unwrap();
        assert_eq!(still_pending.status, TaskStatus::Pending);
    }

    #[tokio::test]
    async fn browser_install_and_uninstall_require_an_admin_author() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-admin-only").await;
        let operator = operator_with_access(&pool, "alice", vm.id).await;
        let admin = admin_user(&pool, "root").await;

        let refused = browser_install_task(&pool, vm.id, &operator.id.to_string()).await;
        make_older(&pool, refused.id).await;
        let valid = browser_install_task(&pool, vm.id, &admin.id.to_string()).await;
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;

        let refused = task::create_uninstall_task(&pool, vm.id, operator.id.to_string())
            .await
            .unwrap();
        make_older(&pool, refused.id).await;
        let valid = task::create_uninstall_task(&pool, vm.id, admin.id.to_string())
            .await
            .unwrap();
        assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
    }

    #[tokio::test]
    async fn concurrent_claims_never_double_deliver() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-concurrent").await;
        let t = action_task(&pool, vm.id, "status", "system").await;
        let (a, b) = tokio::join!(
            task::claim_next_task(&pool, vm.id),
            task::claim_next_task(&pool, vm.id)
        );
        let handed: Vec<_> = [a.unwrap().task, b.unwrap().task]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(handed.len(), 1, "exactly one worker receives the task");
        assert_eq!(handed[0].id, t.id);
    }

    #[tokio::test]
    async fn revoke_and_claim_race_never_leaves_a_pending_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        for i in 0..20 {
            let vm = active_vm(&pool, &format!("vm-race-{i}")).await;
            vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
                .await
                .unwrap();
            let queued = command_task(&pool, vm.id, "id", "system").await;
            let (revoked, claimed) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(
                        vm::revoke(&pool, vm.id),
                        task::claim_next_task(&pool, vm.id)
                    )
                })
                .await
                .expect("revoke and claim must not deadlock");
            revoked.expect("revoke must not fail").expect("vm exists");
            let claimed = claimed.expect("claim must not fail");
            if let Some(task) = claimed.task {
                assert_eq!(task.id, queued.id);
                assert_eq!(task.status, TaskStatus::Dispatched);
            }
            let row = task::get_by_id(&pool, queued.id).await.unwrap().unwrap();
            assert!(
                matches!(row.status, TaskStatus::Dispatched | TaskStatus::Cancelled),
                "iteration {i}: task must be dispatched or cancelled, got {:?}",
                row.status
            );
        }
    }

    #[tokio::test]
    async fn insert_into_a_revoked_vm_is_refused_without_a_row() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-insert-revoked").await;
        vm::revoke(&pool, vm.id).await.unwrap().unwrap();
        let created = task::insert_idempotent(
            &pool,
            TaskNew {
                vm_id: vm.id,
                task_type: TaskType::Command,
                action_name: None,
                payload: json!({"command": "id", "timeout": 60}),
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await;
        assert!(
            matches!(created, Err(crate::db::DbError::VmRevoked)),
            "queuing a task on a revoked VM must be refused, got {created:?}"
        );
        let (rows,): (i64,) = sqlx::query_as("SELECT count(*) FROM tasks WHERE vm_id = $1")
            .bind(vm.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0, "no task row may be inserted for a revoked VM");
    }

    #[tokio::test]
    async fn revoke_and_task_insert_race_never_leaves_a_pending_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        for i in 0..20 {
            let vm = active_vm(&pool, &format!("vm-insert-race-{i}")).await;
            vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
                .await
                .unwrap();
            let (revoked, created) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(
                        vm::revoke(&pool, vm.id),
                        task::create_command_task(
                            &pool,
                            CommandTaskNew {
                                vm_id: vm.id,
                                command: "id".into(),
                                timeout_seconds: 60,
                                created_by: "system".into(),
                                idempotency_key: None,
                            }
                        )
                    )
                })
                .await
                .expect("revoke and insert must not deadlock");
            revoked.expect("revoke must not fail").expect("vm exists");
            match created {
                Ok(task) => assert_eq!(task.status, TaskStatus::Pending),
                Err(crate::db::DbError::VmRevoked) => {}
                Err(e) => panic!("iteration {i}: unexpected insert error: {e:?}"),
            }
            let (pending,): (i64,) = sqlx::query_as(
                "SELECT count(*) FROM tasks \
                 WHERE vm_id = $1 AND status = 'pending'::task_status",
            )
            .bind(vm.id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                pending, 0,
                "iteration {i}: a revoked VM must not keep a pending task"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_idempotent_inserts_return_one_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-idempotent-race").await;
        let make = || CommandTaskNew {
            vm_id: vm.id,
            command: "echo same".into(),
            timeout_seconds: 60,
            created_by: "system".into(),
            idempotency_key: Some("race-key".into()),
        };
        let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                task::create_command_task(&pool, make()),
                task::create_command_task(&pool, make())
            )
        })
        .await
        .expect("concurrent idempotent inserts must not deadlock");
        let a = a.expect("first insert");
        let b = b.expect("second insert");
        assert_eq!(a.id, b.id, "both calls return the same task");
        let (rows,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tasks WHERE vm_id = $1 AND idempotency_key = $2")
                .bind(vm.id)
                .bind("race-key")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rows, 1, "exactly one task row for the key");
    }

    #[tokio::test]
    async fn custom_action_task_without_commands_gets_its_own_reason() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-custom-no-commands").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Custom)
            .await
            .unwrap();
        let action = custom_action_on_vm(&pool, vm.id, "restart-nginx").await;
        let refused = task::insert_idempotent(
            &pool,
            TaskNew {
                vm_id: vm.id,
                task_type: TaskType::Action,
                action_name: Some(action.name.clone()),
                payload: json!({"action": action.name, "timeout": 60}),
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        make_older(&pool, refused.id).await;
        let valid = action_task(&pool, vm.id, "status", "system").await;
        let outcome = assert_cancelled_then_valid(&pool, vm.id, refused.id, valid.id).await;
        assert_eq!(
            outcome.cancelled[0].reason,
            "custom action task has no commands"
        );
    }

    // ---- sweep_timeouts (N27) ---------------------------------------------

    async fn dispatch_ago(pool: &PgPool, id: Uuid, seconds: i64) {
        sqlx::query(
            "UPDATE tasks SET status = 'dispatched'::task_status, \
             dispatched_at = now() - make_interval(secs => $2), updated_at = now() \
             WHERE id = $1",
        )
        .bind(id)
        .bind(seconds as f64)
        .execute(pool)
        .await
        .unwrap();
    }

    fn sweep_cfg(grace_seconds: i64, dead_letter_retries: i32) -> task::SweepConfig {
        task::SweepConfig {
            grace_seconds,
            dead_letter_retries,
        }
    }

    #[tokio::test]
    async fn sweep_fails_stale_command_instead_of_redelivering_it() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-command").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let t = command_task(&pool, vm.id, "echo hi", "system").await;
        let claimed = task::claim_next_task(&pool, vm.id)
            .await
            .unwrap()
            .task
            .unwrap();
        assert_eq!(claimed.id, t.id);
        dispatch_ago(&pool, t.id, 3600).await;

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3)).await.unwrap();
        assert_eq!(sweep.swept, 1);
        assert!(sweep.requeued_vm_ids.is_empty());
        assert!(sweep.dead_lettered.is_empty());
        assert_eq!(sweep.failed, vec![t.id]);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.error.as_deref(), Some("worker lost, not retried"));
        assert!(row.finished_at.is_some());
        assert_eq!(row.retries, 0);

        let again = task::claim_next_task(&pool, vm.id).await.unwrap();
        assert!(
            again.task.is_none(),
            "a failed task must never be handed out again"
        );
    }

    #[tokio::test]
    async fn sweep_requeues_then_dead_letters_stale_idempotent_status_action() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-status").await;
        let t = action_task(&pool, vm.id, "status", "system").await;
        let claimed = task::claim_next_task(&pool, vm.id)
            .await
            .unwrap()
            .task
            .unwrap();
        assert_eq!(claimed.id, t.id);
        dispatch_ago(&pool, t.id, 3600).await;

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 1)).await.unwrap();
        assert_eq!(sweep.swept, 1);
        assert_eq!(sweep.requeued_vm_ids, vec![vm.id]);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Pending);
        assert_eq!(row.retries, 1);
        assert!(row.dispatched_at.is_none());

        dispatch_ago(&pool, t.id, 3600).await;
        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 1)).await.unwrap();
        assert_eq!(sweep.swept, 1);
        assert_eq!(sweep.dead_lettered, vec![t.id]);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::DeadLetter);
        assert_eq!(
            row.error.as_deref(),
            Some("exceeded retry budget (dead-lettered)")
        );
        assert!(row.finished_at.is_some());
    }

    #[tokio::test]
    async fn sweep_keeps_a_long_command_within_its_payload_timeout() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-long-command").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Unrestricted)
            .await
            .unwrap();
        let t = task::create_command_task(
            &pool,
            CommandTaskNew {
                vm_id: vm.id,
                command: "sleep 3000".into(),
                timeout_seconds: 3600,
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        dispatch_ago(&pool, t.id, 600).await;

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3)).await.unwrap();
        assert_eq!(sweep.swept, 0);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Dispatched);
        assert_eq!(row.retries, 0);
        assert!(row.error.is_none());
    }

    #[tokio::test]
    async fn sweep_keeps_a_browser_task_within_its_payload_timeout() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-browser").await;
        vm::set_browser_enabled(&pool, vm.id, true).await.unwrap();
        let t = task::create_browser_task(
            &pool,
            BrowserTaskNew {
                vm_id: vm.id,
                steps: json!([{"action": "get_text"}]),
                timeout_seconds: 600,
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        dispatch_ago(&pool, t.id, 300).await;

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3)).await.unwrap();
        assert_eq!(sweep.swept, 0);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Dispatched);
        assert_eq!(row.retries, 0);
        assert!(row.error.is_none());
    }

    #[tokio::test]
    async fn sweep_gives_download_tasks_at_least_nine_hundred_seconds() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-downloads").await;
        let update = task::create_update_task(
            &pool,
            UpdateTaskNew {
                vm_id: vm.id,
                target_version: "v1.0.0".into(),
                urls: json!({"download_url": "https://example.com/worker"}),
                created_by: "system".into(),
            },
        )
        .await
        .unwrap();
        let install = task::create_browser_install_task(
            &pool,
            BrowserInstallTaskNew {
                vm_id: vm.id,
                version: "v0.2.4".into(),
                sha256: json!({"amd64": "a".repeat(64)}),
                created_by: "system".into(),
            },
        )
        .await
        .unwrap();
        dispatch_ago(&pool, update.id, 600).await;
        dispatch_ago(&pool, install.id, 600).await;

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3)).await.unwrap();
        assert_eq!(sweep.swept, 0);
        for id in [update.id, install.id] {
            let row = task::get_by_id(&pool, id).await.unwrap().unwrap();
            assert_eq!(row.status, TaskStatus::Dispatched);
            assert_eq!(row.retries, 0);
            assert!(row.error.is_none());
        }
    }

    #[tokio::test]
    async fn sweep_scales_custom_action_delay_by_command_count() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-custom").await;
        vm::set_exec_mode(&pool, vm.id, ExecMode::Custom)
            .await
            .unwrap();
        let tag = tag::create_tag(&pool, "sweep-custom-tag", "#46d39a")
            .await
            .unwrap();
        tag::set_vm_tags(&pool, vm.id, &[tag.id]).await.unwrap();
        let action = custom_action::create(
            &pool,
            custom_action::CustomActionNew {
                name: "two-steps".into(),
                description: String::new(),
                commands: vec![
                    vec!["echo".into(), "one".into()],
                    vec!["echo".into(), "two".into()],
                ],
                created_by: Some("admin".into()),
                tag_ids: vec![tag.id],
            },
        )
        .await
        .unwrap();
        let t = task::insert_idempotent(
            &pool,
            TaskNew {
                vm_id: vm.id,
                task_type: TaskType::Action,
                action_name: Some(action.name.clone()),
                payload: json!({
                    "action": action.name,
                    "commands": action.commands,
                    "timeout": 60,
                }),
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        dispatch_ago(&pool, t.id, 150).await;

        // timeout 60 x 2 commands = 120 s expected, + 60 s grace = 180 s.
        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3)).await.unwrap();
        assert_eq!(sweep.swept, 0);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Dispatched);
        assert_eq!(row.retries, 0);
    }

    #[tokio::test]
    async fn sweep_treats_a_custom_action_named_status_as_non_idempotent() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-custom-status").await;
        let tag = tag::create_tag(&pool, "sweep-status-tag", "#46d39a")
            .await
            .unwrap();
        tag::set_vm_tags(&pool, vm.id, &[tag.id]).await.unwrap();
        let action = custom_action::create(
            &pool,
            custom_action::CustomActionNew {
                name: "status".into(),
                description: String::new(),
                commands: vec![vec!["echo".into(), "custom".into()]],
                created_by: Some("admin".into()),
                tag_ids: vec![tag.id],
            },
        )
        .await
        .unwrap();
        let t = task::insert_idempotent(
            &pool,
            TaskNew {
                vm_id: vm.id,
                task_type: TaskType::Action,
                action_name: Some(action.name.clone()),
                payload: json!({
                    "action": action.name,
                    "commands": action.commands,
                    "timeout": 60,
                }),
                created_by: "system".into(),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        dispatch_ago(&pool, t.id, 3600).await;

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3)).await.unwrap();
        assert_eq!(sweep.swept, 1);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.error.as_deref(), Some("worker lost, not retried"));
        assert_eq!(row.retries, 0);
    }

    #[tokio::test]
    async fn sweep_fails_idempotent_action_on_a_revoked_vm() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-revoked").await;
        let t = action_task(&pool, vm.id, "status", "system").await;
        dispatch_ago(&pool, t.id, 3600).await;
        vm::revoke(&pool, vm.id).await.unwrap();

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3)).await.unwrap();
        assert_eq!(sweep.swept, 1);
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.error.as_deref(), Some("worker lost, not retried"));
        assert_eq!(row.retries, 0);
    }

    #[tokio::test]
    async fn sweep_handles_malformed_timeouts_without_failing_other_tasks() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-malformed").await;
        let payloads = [
            json!({"command": "echo absent"}),
            json!({"command": "echo text", "timeout": "soon"}),
            json!({"command": "echo negative", "timeout": -5}),
            json!({"command": "echo huge", "timeout": 1e300}),
        ];
        let mut ids = Vec::new();
        for payload in payloads {
            let t = task::insert_idempotent(
                &pool,
                TaskNew {
                    vm_id: vm.id,
                    task_type: TaskType::Command,
                    action_name: None,
                    payload,
                    created_by: "system".into(),
                    idempotency_key: None,
                },
            )
            .await
            .unwrap();
            dispatch_ago(&pool, t.id, 600).await;
            ids.push(t.id);
        }

        let sweep = task::sweep_timeouts(&pool, sweep_cfg(60, 3))
            .await
            .expect("a malformed payload must not fail the sweep");
        // absent / text / negative fall back to 60 s (delay 120 s) and are
        // swept; the huge timeout clamps to 86_400 s and is left alone.
        assert_eq!(sweep.swept, 3);
        for id in &ids[..3] {
            let row = task::get_by_id(&pool, *id).await.unwrap().unwrap();
            assert_eq!(row.status, TaskStatus::Failed);
            assert_eq!(row.error.as_deref(), Some("worker lost, not retried"));
        }
        let huge = task::get_by_id(&pool, ids[3]).await.unwrap().unwrap();
        assert_eq!(huge.status, TaskStatus::Dispatched);
        assert_eq!(huge.retries, 0);
    }

    #[tokio::test]
    async fn revoke_and_sweep_race_never_leaves_a_pending_task() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        for i in 0..20 {
            let vm = active_vm(&pool, &format!("vm-sweep-revoke-{i}")).await;
            let t = action_task(&pool, vm.id, "status", "system").await;
            let claimed = task::claim_next_task(&pool, vm.id)
                .await
                .unwrap()
                .task
                .unwrap();
            assert_eq!(claimed.id, t.id);
            dispatch_ago(&pool, t.id, 3600).await;

            let (revoked, swept) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(
                        vm::revoke(&pool, vm.id),
                        task::sweep_timeouts(&pool, sweep_cfg(60, 3))
                    )
                })
                .await
                .expect("revoke and sweep must not deadlock");
            let _revoked = revoked.expect("revoke must not fail").expect("vm exists");
            let swept = swept.expect("sweep must not fail");
            assert_eq!(swept.swept, 1, "iteration {i}: late task swept once");
            let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
            assert_ne!(
                row.status,
                TaskStatus::Pending,
                "iteration {i}: a revoked VM must never keep a pending task"
            );
            assert!(
                matches!(row.status, TaskStatus::Cancelled | TaskStatus::Failed),
                "iteration {i}: unexpected status {:?}",
                row.status
            );
        }
    }

    #[tokio::test]
    async fn sweep_does_not_modify_a_task_finished_before_its_lock() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let vm = active_vm(&pool, "vm-sweep-finished").await;
        let t = action_task(&pool, vm.id, "status", "system").await;
        let claimed = task::claim_next_task(&pool, vm.id)
            .await
            .unwrap()
            .task
            .unwrap();
        assert_eq!(claimed.id, t.id);
        dispatch_ago(&pool, t.id, 3600).await;

        // Block the sweep on the VM row after its unlocked read.
        let mut lock_tx = pool.begin().await.unwrap();
        let _: (Uuid,) = sqlx::query_as("SELECT id FROM vms WHERE id = $1 FOR UPDATE")
            .bind(vm.id)
            .fetch_one(&mut *lock_tx)
            .await
            .unwrap();
        let sweep_pool = pool.clone();
        let handle =
            tokio::spawn(async move { task::sweep_timeouts(&sweep_pool, sweep_cfg(60, 3)).await });
        for _ in 0..200 {
            if handle.is_finished() {
                break;
            }
            let (waiting,): (i64,) =
                sqlx::query_as("SELECT count(*) FROM pg_locks WHERE NOT granted")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let submitted = task::submit_result(
            &pool,
            task::SubmitResult {
                task_id: t.id,
                vm_id: vm.id,
                status: TaskStatus::Succeeded,
                exit_code: Some(0),
                stdout: Some("done".into()),
                stderr: None,
                error: None,
                output_cap_bytes: 1024,
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(submitted.changed);
        lock_tx.rollback().await.unwrap();

        let sweep = tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("sweep finishes after the lock is released")
            .unwrap()
            .expect("sweep must not fail");
        assert_eq!(sweep.swept, 0, "a finished task must not be swept");
        assert!(sweep.failed.is_empty());
        assert!(sweep.dead_lettered.is_empty());
        let row = task::get_by_id(&pool, t.id).await.unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Succeeded);
        assert_eq!(row.stdout.as_deref(), Some("done"));
        assert!(row.error.is_none());
        assert_eq!(row.retries, 0);
    }

    #[tokio::test]
    async fn submit_result_is_not_blocked_while_sweep_waits_for_a_vm_lock() {
        let Some((pool, _guard)) = fresh_pool().await else {
            return;
        };
        let late_vm = active_vm(&pool, "vm-sweep-lock-late").await;
        let recent_vm = active_vm(&pool, "vm-sweep-lock-recent").await;

        let late = action_task(&pool, late_vm.id, "status", "system").await;
        let late_claimed = task::claim_next_task(&pool, late_vm.id)
            .await
            .unwrap()
            .task
            .unwrap();
        assert_eq!(late_claimed.id, late.id);
        dispatch_ago(&pool, late.id, 3600).await;

        let recent = action_task(&pool, recent_vm.id, "status", "system").await;
        let recent_claimed = task::claim_next_task(&pool, recent_vm.id)
            .await
            .unwrap()
            .task
            .unwrap();
        assert_eq!(recent_claimed.id, recent.id);

        // Hold the late task's VM row: the sweep must wait there before it
        // touches any task row.
        let mut lock_tx = pool.begin().await.unwrap();
        let _: (Uuid,) = sqlx::query_as("SELECT id FROM vms WHERE id = $1 FOR UPDATE")
            .bind(late_vm.id)
            .fetch_one(&mut *lock_tx)
            .await
            .unwrap();
        let sweep_pool = pool.clone();
        let sweep =
            tokio::spawn(async move { task::sweep_timeouts(&sweep_pool, sweep_cfg(60, 3)).await });
        for _ in 0..200 {
            if sweep.is_finished() {
                break;
            }
            let (waiting,): (i64,) =
                sqlx::query_as("SELECT count(*) FROM pg_locks WHERE NOT granted")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            !sweep.is_finished(),
            "the sweep must wait on the late task's VM lock"
        );

        let recent_outcome = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            task::submit_result(
                &pool,
                task::SubmitResult {
                    task_id: recent.id,
                    vm_id: recent_vm.id,
                    status: TaskStatus::Succeeded,
                    exit_code: Some(0),
                    stdout: None,
                    stderr: None,
                    error: None,
                    output_cap_bytes: 1024,
                },
            ),
        )
        .await
        .expect("submit_result on a recent task must not be blocked by the sweep")
        .unwrap()
        .unwrap();
        assert!(recent_outcome.changed);
        assert_eq!(recent_outcome.task.status, TaskStatus::Succeeded);

        lock_tx.rollback().await.unwrap();
        let swept = tokio::time::timeout(std::time::Duration::from_secs(5), sweep)
            .await
            .expect("sweep finishes after the lock is released")
            .unwrap()
            .expect("sweep must not fail");
        assert_eq!(swept.swept, 1);
    }
}
