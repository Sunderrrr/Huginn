//! State and data access: [`AdminState`], the [`AdminStore`] trait the routes
//! are written against, and the sqlx-backed [`PgStore`] implementation.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::config::Config;
use crate::db::DbError;
use crate::models::audit::AuditNew;
use crate::models::custom_action::{CustomAction, CustomActionNew, CustomActionPatch};
use crate::models::enrollment::{EnrollmentToken, EnrollmentTokenNew};
use crate::models::mcp_token::{McpToken, McpTokenCandidate, McpTokenNew, RateProfile};
use crate::models::scheduled_command::{ScheduledCommand, ScheduledCommandNew};
use crate::models::setting::{Setting, SettingValues};
use crate::models::tag::{Tag, TagPatch};
use crate::models::user::User;
use crate::security::SecurityConfig;

use super::schedules::SchedulePatch;

/// Boxed future returned by [`AdminStore`] methods (dyn-compatible async trait).
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Everything the admin routes need. Cheap to clone.
#[derive(Clone)]
pub struct AdminState {
    pub config: Config,
    pub security: SecurityConfig,
    pub store: Arc<dyn AdminStore>,
}

impl AdminState {
    /// Production state backed by the sqlx data layer.
    pub fn new(pool: sqlx::PgPool, config: Config) -> Self {
        let security = SecurityConfig::new(
            &config.mfa_encryption_key,
            &config.jwt_secret,
            &config.secret_hash_key,
        );
        Self {
            config,
            security,
            store: Arc::new(PgStore { pool }),
        }
    }

    /// The hard global request-body cap (`app/main.py` middleware): the largest
    /// legitimate body is a worker result carrying stdout+stderr each up to
    /// `max_output_bytes`.
    pub fn global_body_cap(&self) -> usize {
        self.config.max_output_bytes * 2 + 65_536
    }
}

impl std::fmt::Debug for AdminState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminState").finish_non_exhaustive()
    }
}

/// The data the admin routes touch. Mirrors `app/services/*` query semantics
/// one level down (the `crate::models` layer), so the routes stay pure
/// request/response + validation and tests can swap in an in-memory store.
pub trait AdminStore: Send + Sync {
    // users (principal resolution)
    fn get_user(&self, id: Uuid) -> StoreFuture<'_, Result<Option<User>, DbError>>;

    // settings (single row)
    fn get_settings(&self) -> StoreFuture<'_, Result<Option<Setting>, DbError>>;
    fn save_settings(&self, values: SettingValues) -> StoreFuture<'_, Result<Setting, DbError>>;
    fn save_settings_audited(
        &self,
        values: SettingValues,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<Setting, DbError>> {
        Box::pin(async move {
            let row = self.save_settings(values).await?;
            let event_type = entry.event_type.clone();
            self.record_audit(entry).await?;
            crate::services::audit_anchor::notify_if_sensitive(&event_type);
            Ok(row)
        })
    }

    // mcp tokens
    fn list_mcp_tokens(&self, user_id: Uuid) -> StoreFuture<'_, Result<Vec<McpToken>, DbError>>;
    fn list_all_mcp_tokens(&self) -> StoreFuture<'_, Result<Vec<(McpToken, User)>, DbError>>;
    fn create_mcp_token(&self, new: McpTokenNew) -> StoreFuture<'_, Result<McpToken, DbError>>;
    fn create_mcp_token_audited(
        &self,
        new: McpTokenNew,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<McpToken, DbError>> {
        Box::pin(async move {
            let token = self.create_mcp_token(new).await?;
            let event_type = entry.event_type.clone();
            self.record_audit(entry).await?;
            crate::services::audit_anchor::notify_if_sensitive(&event_type);
            Ok(token)
        })
    }
    fn set_mcp_allowed_ip(
        &self,
        token_id: Uuid,
        user_id: Uuid,
        allowed_ip: Option<String>,
    ) -> StoreFuture<'_, Result<Option<McpToken>, DbError>>;
    fn set_mcp_rate_profile(
        &self,
        token_id: Uuid,
        rate_profile: RateProfile,
    ) -> StoreFuture<'_, Result<Option<McpToken>, DbError>>;
    fn revoke_mcp_token(
        &self,
        token_id: Uuid,
        user_id: Uuid,
    ) -> StoreFuture<'_, Result<bool, DbError>>;
    fn revoke_mcp_token_audited(
        &self,
        token_id: Uuid,
        user_id: Uuid,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<bool, DbError>> {
        Box::pin(async move {
            if !self.revoke_mcp_token(token_id, user_id).await? {
                return Ok(false);
            }
            let event_type = entry.event_type.clone();
            self.record_audit(entry).await?;
            crate::services::audit_anchor::notify_if_sensitive(&event_type);
            Ok(true)
        })
    }
    fn mcp_token_candidate(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> StoreFuture<'_, Result<Option<McpTokenCandidate>, DbError>>;
    fn touch_mcp_token(
        &self,
        token_id: Uuid,
        at: DateTime<Utc>,
    ) -> StoreFuture<'_, Result<(), DbError>>;

    // tags
    fn list_tags(&self) -> StoreFuture<'_, Result<Vec<Tag>, DbError>>;
    fn get_tag(&self, tag_id: Uuid) -> StoreFuture<'_, Result<Option<Tag>, DbError>>;
    fn create_tag(&self, name: &str, color: &str) -> StoreFuture<'_, Result<Tag, DbError>>;
    fn update_tag(
        &self,
        tag_id: Uuid,
        patch: TagPatch,
    ) -> StoreFuture<'_, Result<Option<Tag>, DbError>>;
    fn delete_tag(&self, tag_id: Uuid) -> StoreFuture<'_, Result<bool, DbError>>;

    // scheduled commands
    fn list_schedules(&self) -> StoreFuture<'_, Result<Vec<ScheduledCommand>, DbError>>;
    fn get_schedule(
        &self,
        schedule_id: Uuid,
    ) -> StoreFuture<'_, Result<Option<ScheduledCommand>, DbError>>;
    fn create_schedule(
        &self,
        new: ScheduledCommandNew,
    ) -> StoreFuture<'_, Result<ScheduledCommand, DbError>>;
    fn update_schedule(
        &self,
        schedule_id: Uuid,
        patch: SchedulePatch,
    ) -> StoreFuture<'_, Result<Option<ScheduledCommand>, DbError>>;
    fn delete_schedule(&self, schedule_id: Uuid) -> StoreFuture<'_, Result<bool, DbError>>;

    // custom actions
    fn list_actions(&self) -> StoreFuture<'_, Result<Vec<CustomAction>, DbError>>;
    fn get_action(&self, action_id: Uuid)
        -> StoreFuture<'_, Result<Option<CustomAction>, DbError>>;
    fn create_action(&self, new: CustomActionNew)
        -> StoreFuture<'_, Result<CustomAction, DbError>>;
    fn update_action(
        &self,
        action_id: Uuid,
        patch: CustomActionPatch,
    ) -> StoreFuture<'_, Result<Option<CustomAction>, DbError>>;
    fn remove_action(&self, action_id: Uuid) -> StoreFuture<'_, Result<bool, DbError>>;
    fn action_tag_ids(&self, action_id: Uuid) -> StoreFuture<'_, Result<Vec<Uuid>, DbError>>;

    // enrollment tokens
    fn create_enrollment_token(
        &self,
        new: EnrollmentTokenNew,
    ) -> StoreFuture<'_, Result<EnrollmentToken, DbError>>;
    fn create_enrollment_token_audited(
        &self,
        new: EnrollmentTokenNew,
        actor_type: crate::models::enums::ActorType,
        actor_id: String,
        source_ip: Option<String>,
    ) -> StoreFuture<'_, Result<EnrollmentToken, DbError>> {
        Box::pin(async move {
            let max_uses = new.max_uses;
            let auto_approve = new.auto_approve;
            let token = self.create_enrollment_token(new).await?;
            let mut entry = AuditNew::new(actor_type, actor_id, "token_create");
            entry.detail = serde_json::json!({
                "token_id": token.id.to_string(),
                "max_uses": max_uses,
                "auto_approve": auto_approve,
            });
            entry.source_ip = source_ip;
            let event_type = entry.event_type.clone();
            self.record_audit(entry).await?;
            crate::services::audit_anchor::notify_if_sensitive(&event_type);
            Ok(token)
        })
    }
    fn list_enrollment_tokens(&self) -> StoreFuture<'_, Result<Vec<EnrollmentToken>, DbError>>;
    fn revoke_enrollment_token(
        &self,
        token_id: Uuid,
    ) -> StoreFuture<'_, Result<Option<EnrollmentToken>, DbError>>;
    fn revoke_enrollment_token_audited(
        &self,
        token_id: Uuid,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<Option<EnrollmentToken>, DbError>> {
        Box::pin(async move {
            let Some(token) = self.revoke_enrollment_token(token_id).await? else {
                return Ok(None);
            };
            let event_type = entry.event_type.clone();
            self.record_audit(entry).await?;
            crate::services::audit_anchor::notify_if_sensitive(&event_type);
            Ok(Some(token))
        })
    }

    // audit chain
    fn record_audit(&self, entry: AuditNew) -> StoreFuture<'_, Result<(), DbError>>;
}

/// [`AdminStore`] over the sqlx data layer (production).
pub struct PgStore {
    pub pool: sqlx::PgPool,
}

impl AdminStore for PgStore {
    fn get_user(&self, id: Uuid) -> StoreFuture<'_, Result<Option<User>, DbError>> {
        Box::pin(async move { crate::models::user::get_by_id(&self.pool, id).await })
    }

    fn get_settings(&self) -> StoreFuture<'_, Result<Option<Setting>, DbError>> {
        Box::pin(async move { crate::models::setting::get_settings_row(&self.pool).await })
    }

    fn save_settings(&self, values: SettingValues) -> StoreFuture<'_, Result<Setting, DbError>> {
        Box::pin(async move { crate::models::setting::upsert(&self.pool, values).await })
    }

    fn save_settings_audited(
        &self,
        values: SettingValues,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<Setting, DbError>> {
        Box::pin(async move {
            let mut tx = self.pool.begin().await?;
            let updated = crate::models::setting::upsert_tx(&mut tx, values).await?;
            let audit = crate::models::audit::append_chained_on(&mut tx, entry).await?;
            tx.commit().await?;
            crate::services::audit_anchor::notify_if_sensitive(&audit.event_type);
            Ok(updated)
        })
    }

    fn list_mcp_tokens(&self, user_id: Uuid) -> StoreFuture<'_, Result<Vec<McpToken>, DbError>> {
        Box::pin(
            async move { crate::models::mcp_token::list_for_user(&self.pool, user_id, true).await },
        )
    }

    fn list_all_mcp_tokens(&self) -> StoreFuture<'_, Result<Vec<(McpToken, User)>, DbError>> {
        Box::pin(
            async move { crate::models::mcp_token::list_all_active_with_owners(&self.pool).await },
        )
    }

    fn create_mcp_token(&self, new: McpTokenNew) -> StoreFuture<'_, Result<McpToken, DbError>> {
        Box::pin(async move { crate::models::mcp_token::create(&self.pool, new).await })
    }

    fn create_mcp_token_audited(
        &self,
        new: McpTokenNew,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<McpToken, DbError>> {
        Box::pin(async move {
            let mut tx = self.pool.begin().await?;
            let token = crate::models::mcp_token::create_tx(&mut tx, new).await?;
            let audit = crate::models::audit::append_chained_on(&mut tx, entry).await?;
            tx.commit().await?;
            crate::services::audit_anchor::notify_if_sensitive(&audit.event_type);
            Ok(token)
        })
    }

    fn set_mcp_allowed_ip(
        &self,
        token_id: Uuid,
        user_id: Uuid,
        allowed_ip: Option<String>,
    ) -> StoreFuture<'_, Result<Option<McpToken>, DbError>> {
        Box::pin(async move {
            crate::models::mcp_token::set_allowed_ip(
                &self.pool,
                token_id,
                user_id,
                allowed_ip.as_deref(),
            )
            .await
        })
    }

    fn set_mcp_rate_profile(
        &self,
        token_id: Uuid,
        rate_profile: RateProfile,
    ) -> StoreFuture<'_, Result<Option<McpToken>, DbError>> {
        Box::pin(async move {
            crate::models::mcp_token::set_rate_profile(&self.pool, token_id, rate_profile).await
        })
    }

    fn revoke_mcp_token(
        &self,
        token_id: Uuid,
        user_id: Uuid,
    ) -> StoreFuture<'_, Result<bool, DbError>> {
        Box::pin(
            async move { crate::models::mcp_token::revoke(&self.pool, token_id, user_id).await },
        )
    }

    fn revoke_mcp_token_audited(
        &self,
        token_id: Uuid,
        user_id: Uuid,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<bool, DbError>> {
        Box::pin(async move {
            let mut tx = self.pool.begin().await?;
            if !crate::models::mcp_token::revoke_tx(&mut tx, token_id, user_id).await? {
                return Ok(false);
            }
            let audit = crate::models::audit::append_chained_on(&mut tx, entry).await?;
            tx.commit().await?;
            crate::services::audit_anchor::notify_if_sensitive(&audit.event_type);
            Ok(true)
        })
    }

    fn mcp_token_candidate(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> StoreFuture<'_, Result<Option<McpTokenCandidate>, DbError>> {
        // Owned copy so the future only borrows `self` (the trait's `'_`).
        let token_hash = token_hash.to_owned();
        Box::pin(async move {
            crate::models::mcp_token::get_candidate_by_token_hash(&self.pool, &token_hash, now)
                .await
        })
    }

    fn touch_mcp_token(
        &self,
        token_id: Uuid,
        at: DateTime<Utc>,
    ) -> StoreFuture<'_, Result<(), DbError>> {
        Box::pin(async move {
            crate::models::mcp_token::touch_last_used(&self.pool, token_id, at)
                .await
                .map(|_| ())
        })
    }

    fn list_tags(&self) -> StoreFuture<'_, Result<Vec<Tag>, DbError>> {
        Box::pin(async move { crate::models::tag::list_tags(&self.pool).await })
    }

    fn get_tag(&self, tag_id: Uuid) -> StoreFuture<'_, Result<Option<Tag>, DbError>> {
        Box::pin(async move { crate::models::tag::get_tag(&self.pool, tag_id).await })
    }

    fn create_tag(&self, name: &str, color: &str) -> StoreFuture<'_, Result<Tag, DbError>> {
        let (name, color) = (name.to_owned(), color.to_owned());
        Box::pin(async move { crate::models::tag::create_tag(&self.pool, &name, &color).await })
    }

    fn update_tag(
        &self,
        tag_id: Uuid,
        patch: TagPatch,
    ) -> StoreFuture<'_, Result<Option<Tag>, DbError>> {
        Box::pin(async move { crate::models::tag::update_tag(&self.pool, tag_id, patch).await })
    }

    fn delete_tag(&self, tag_id: Uuid) -> StoreFuture<'_, Result<bool, DbError>> {
        Box::pin(async move { crate::models::tag::delete_tag(&self.pool, tag_id).await })
    }

    fn list_schedules(&self) -> StoreFuture<'_, Result<Vec<ScheduledCommand>, DbError>> {
        Box::pin(async move { crate::models::scheduled_command::list_schedules(&self.pool).await })
    }

    fn get_schedule(
        &self,
        schedule_id: Uuid,
    ) -> StoreFuture<'_, Result<Option<ScheduledCommand>, DbError>> {
        Box::pin(
            async move { crate::models::scheduled_command::get(&self.pool, schedule_id).await },
        )
    }

    fn create_schedule(
        &self,
        new: ScheduledCommandNew,
    ) -> StoreFuture<'_, Result<ScheduledCommand, DbError>> {
        Box::pin(async move { crate::models::scheduled_command::create(&self.pool, new).await })
    }

    fn update_schedule(
        &self,
        schedule_id: Uuid,
        patch: SchedulePatch,
    ) -> StoreFuture<'_, Result<Option<ScheduledCommand>, DbError>> {
        Box::pin(async move {
            let clear_vm = matches!(patch.target_vm_id, Some(None));
            let clear_tag = matches!(patch.target_tag_id, Some(None));
            let clear_action = matches!(patch.action_name, Some(None));
            let clear_command = matches!(patch.command, Some(None));
            let model_patch = crate::models::scheduled_command::ScheduledCommandPatch {
                name: patch.name,
                enabled: patch.enabled,
                target_kind: patch.target_kind,
                target_vm_id: patch.target_vm_id.flatten(),
                clear_target_vm_id: clear_vm,
                target_tag_id: patch.target_tag_id.flatten(),
                clear_target_tag_id: clear_tag,
                task_kind: patch.task_kind,
                action_name: patch.action_name.flatten(),
                clear_action_name: clear_action,
                params: patch.params,
                command: patch.command.flatten(),
                clear_command,
                cron_expression: patch.cron_expression,
            };
            crate::models::scheduled_command::update(&self.pool, schedule_id, model_patch).await
        })
    }

    fn delete_schedule(&self, schedule_id: Uuid) -> StoreFuture<'_, Result<bool, DbError>> {
        Box::pin(
            async move { crate::models::scheduled_command::delete(&self.pool, schedule_id).await },
        )
    }

    fn list_actions(&self) -> StoreFuture<'_, Result<Vec<CustomAction>, DbError>> {
        Box::pin(async move { crate::models::custom_action::list_all(&self.pool).await })
    }

    fn get_action(
        &self,
        action_id: Uuid,
    ) -> StoreFuture<'_, Result<Option<CustomAction>, DbError>> {
        Box::pin(async move { crate::models::custom_action::get(&self.pool, action_id).await })
    }

    fn create_action(
        &self,
        new: CustomActionNew,
    ) -> StoreFuture<'_, Result<CustomAction, DbError>> {
        Box::pin(async move { crate::models::custom_action::create(&self.pool, new).await })
    }

    fn update_action(
        &self,
        action_id: Uuid,
        patch: CustomActionPatch,
    ) -> StoreFuture<'_, Result<Option<CustomAction>, DbError>> {
        Box::pin(
            async move { crate::models::custom_action::update(&self.pool, action_id, patch).await },
        )
    }

    fn remove_action(&self, action_id: Uuid) -> StoreFuture<'_, Result<bool, DbError>> {
        Box::pin(async move { crate::models::custom_action::remove(&self.pool, action_id).await })
    }

    fn action_tag_ids(&self, action_id: Uuid) -> StoreFuture<'_, Result<Vec<Uuid>, DbError>> {
        Box::pin(
            async move { crate::models::custom_action::tag_ids_for(&self.pool, action_id).await },
        )
    }

    fn create_enrollment_token(
        &self,
        new: EnrollmentTokenNew,
    ) -> StoreFuture<'_, Result<EnrollmentToken, DbError>> {
        Box::pin(async move { crate::models::enrollment::create_token(&self.pool, new).await })
    }

    fn create_enrollment_token_audited(
        &self,
        new: EnrollmentTokenNew,
        actor_type: crate::models::enums::ActorType,
        actor_id: String,
        source_ip: Option<String>,
    ) -> StoreFuture<'_, Result<EnrollmentToken, DbError>> {
        Box::pin(async move {
            let max_uses = new.max_uses;
            let auto_approve = new.auto_approve;
            let mut tx = self.pool.begin().await?;
            let token = crate::models::enrollment::create_token_tx(&mut tx, new).await?;
            let mut entry = AuditNew::new(actor_type, actor_id, "token_create");
            entry.detail = serde_json::json!({
                "token_id": token.id.to_string(),
                "max_uses": max_uses,
                "auto_approve": auto_approve,
            });
            entry.source_ip = source_ip;
            let audit = crate::models::audit::append_chained_on(&mut tx, entry).await?;
            tx.commit().await?;
            crate::services::audit_anchor::notify_if_sensitive(&audit.event_type);
            Ok(token)
        })
    }

    fn list_enrollment_tokens(&self) -> StoreFuture<'_, Result<Vec<EnrollmentToken>, DbError>> {
        Box::pin(async move { crate::models::enrollment::list_tokens(&self.pool).await })
    }

    fn revoke_enrollment_token(
        &self,
        token_id: Uuid,
    ) -> StoreFuture<'_, Result<Option<EnrollmentToken>, DbError>> {
        Box::pin(async move { crate::models::enrollment::revoke_token(&self.pool, token_id).await })
    }

    fn revoke_enrollment_token_audited(
        &self,
        token_id: Uuid,
        entry: AuditNew,
    ) -> StoreFuture<'_, Result<Option<EnrollmentToken>, DbError>> {
        Box::pin(async move {
            let mut tx = self.pool.begin().await?;
            let Some(token) = crate::models::enrollment::revoke_token_tx(&mut tx, token_id).await?
            else {
                return Ok(None);
            };
            let audit = crate::models::audit::append_chained_on(&mut tx, entry).await?;
            tx.commit().await?;
            crate::services::audit_anchor::notify_if_sensitive(&audit.event_type);
            Ok(Some(token))
        })
    }

    fn record_audit(&self, entry: AuditNew) -> StoreFuture<'_, Result<(), DbError>> {
        Box::pin(async move {
            // Hash-chain append: `row_hash = sha256(prev_hash + canonical(fields))`
            // while holding the advisory lock (models::audit).
            crate::models::audit::append_chained(&self.pool, entry)
                .await
                .map(|_| ())
        })
    }
}

impl crate::services::mcp_tokens::McpTokenSource for dyn AdminStore {
    fn candidate(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> crate::services::mcp_tokens::McpTokenFuture<'_, Result<Option<McpTokenCandidate>, DbError>>
    {
        let token_hash = token_hash.to_owned();
        Box::pin(async move { AdminStore::mcp_token_candidate(self, &token_hash, now).await })
    }

    fn touch(
        &self,
        token_id: Uuid,
        at: DateTime<Utc>,
    ) -> crate::services::mcp_tokens::McpTokenFuture<'_, Result<(), DbError>> {
        Box::pin(async move { AdminStore::touch_mcp_token(self, token_id, at).await })
    }
}
