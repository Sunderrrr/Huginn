export type VMState = "pending" | "active" | "offline" | "revoked";
export type ExecMode = "whitelist" | "custom" | "unrestricted";

export interface CustomAction {
  id: string;
  name: string;
  description: string;
  commands: string[]; // canonical command lines (one per command)
  argv: string[][]; // parsed argv vectors (what actually runs)
  enabled: boolean;
  tag_ids: string[];
  created_at: string;
}
export type UserRole = "admin" | "operator" | "readonly";
export type TaskStatus =
  | "pending"
  | "dispatched"
  | "running"
  | "succeeded"
  | "failed"
  | "timeout"
  | "dead_letter"
  | "cancelled";

export interface User {
  id: string;
  username: string;
  email: string | null;
  role: UserRole;
  is_active: boolean;
  vm_ids: string[];
  totp_enabled?: boolean;
  passkey_count?: number;
}

export interface UserCreate {
  username: string;
  password: string;
  email?: string;
  role: UserRole;
  vm_ids?: string[];
}

export interface UserUpdate {
  role?: UserRole;
  is_active?: boolean;
  email?: string;
}

export interface PasswordChange {
  old_password?: string;
  new_password: string;
}

export interface Tag {
  id: string;
  name: string;
  color: string;
  created_at: string;
}

export interface TagCreate {
  name: string;
  color: string;
}

export interface TagUpdate {
  name?: string;
  color?: string;
}

export type ScheduleTargetKind = "vm" | "tag" | "all_active";
export type ScheduleTaskKind = "action" | "command";

export interface Schedule {
  id: string;
  name: string;
  enabled: boolean;
  target_kind: ScheduleTargetKind;
  target_vm_id: string | null;
  target_tag_id: string | null;
  task_kind: ScheduleTaskKind;
  action_name: string | null;
  params: Record<string, string>;
  command: string | null;
  cron_expression: string;
  last_run_at: string | null;
  next_run_at: string | null;
  created_at: string;
}

export interface ScheduleCreate {
  name: string;
  enabled?: boolean;
  target_kind: ScheduleTargetKind;
  target_vm_id?: string | null;
  target_tag_id?: string | null;
  task_kind: ScheduleTaskKind;
  action_name?: string | null;
  params?: Record<string, string>;
  command?: string | null;
  cron_expression: string;
}

export interface VM {
  id: string;
  name: string;
  hostname: string | null;
  ip_address: string | null;
  arch: "amd64" | "arm64";
  // The operating system the worker reported at enrollment ("linux",
  // "windows"). The Obscura engine is Linux-only.
  os: string | null;
  // Human-readable distribution / Windows edition and version reported by the worker.
  system?: string | null;
  state: VMState;
  exec_mode: ExecMode;
  // Local execution-mode ceiling reported by the worker heartbeat; null when
  // an older worker does not report it yet.
  max_exec_mode: ExecMode | null;
  worker_version: string | null;
  last_heartbeat_at: string | null;
  enrolled_at: string | null;
  approved_at: string | null;
  created_at: string;
  tags: Tag[];
  // Browser automation gate (off by default; an admin flips it per VM).
  browser_enabled: boolean;
  // The Obscura engine version the worker reported (null = no engine
  // installed on that node); null until the worker reports it.
  browser_engine_version: string | null;
  // When the worker last reported its engine state.
  browser_engine_reported_at: string | null;
}

export interface Task {
  id: string;
  vm_id: string;
  type: "action" | "command" | "update" | "uninstall" | "browser" | "browser_install";
  action_name: string | null;
  status: TaskStatus;
  exit_code: number | null;
  stdout: string | null;
  stderr: string | null;
  error: string | null;
  output_deleted?: boolean;
  created_at: string;
  finished_at: string | null;
}

// Statuses a task never leaves — used to stop task polling.
export const TERMINAL_TASK_STATUS: ReadonlySet<TaskStatus> = new Set([
  "succeeded",
  "failed",
  "timeout",
  "dead_letter",
  "cancelled",
]);

export interface EnrollmentToken {
  id: string;
  label: string;
  max_uses: number; // 0 = unlimited (reusable join key)
  uses_count: number;
  auto_approve: boolean;
  install_browser: boolean;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface EnrollmentTokenCreated extends EnrollmentToken {
  token: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor_type: "user" | "agent" | "system";
  actor_id: string;
  actor_label: string | null;
  event_type: string;
  vm_id: string | null;
  action_name: string | null;
  command: string | null;
  result_status: string | null;
  exit_code: number | null;
  detail: Record<string, unknown>;
  source_ip: string | null;
}

// Result of GET /api/audit/verify.
export type AuditVerifyReason = "broken_link" | "truncated" | "head_mismatch" | "bad_version";

export interface AuditVerifyResult {
  intact: boolean;
  rows: number;
  legacy_rows: number;
  head_hash: string;
  last_id: number;
  reason?: AuditVerifyReason;
  at_id?: number;
}

// One backup archive object in the S3 bucket.
export interface BackupFile {
  name: string;
  size: number;
  last_modified: string;
}

export interface BackupList {
  backups: BackupFile[];
  configured: boolean;
}

// Result of POST /api/backups — a backup that just ran.
export interface BackupRunResult {
  name: string;
  size: number;
  duration_ms: number;
}

export interface Settings {
  target_worker_version: string;
  target_release_repo: string;
  allowed_release_domains: string[];
  auto_update_enabled: boolean;
  updated_at: string;
  // S3 backup target (admin-only). `backup_s3_secret_key` is write-only: the GET
  // never returns it — only `backup_s3_secret_key_configured` tells whether one is stored.
  backup_s3_enabled?: boolean;
  backup_s3_endpoint?: string | null;
  backup_s3_region?: string | null;
  backup_s3_bucket?: string | null;
  backup_s3_prefix?: string | null;
  backup_s3_access_key?: string | null;
  backup_s3_secret_key?: string | null;
  backup_s3_secret_key_configured?: boolean;
  backup_s3_retention_days?: number | null;
  // age backup encryption: public recipient key + explicit unencrypted opt-in.
  backup_age_recipient?: string | null;
  backup_allow_unencrypted?: boolean;
  enrollment_base_url?: string | null;
  // Browser automation: the pinned Obscura engine release `browser_install`
  // tasks download (admin-only read; workers get it via the task payload).
  browser_engine_version?: string;
  browser_engine_sha256_amd64?: string;
  browser_engine_sha256_arm64?: string;
  browser_engine_auto_update?: boolean;
  browser_engine_check_time?: string;
  browser_engine_last_check_at?: string;
  browser_engine_last_check_result?: string;
  browser_engine_proposal_version?: string;
  browser_engine_proposal_sha256_amd64?: string;
  browser_engine_proposal_sha256_arm64?: string;
  browser_engine_proposal_at?: string | null;
  browser_engine_proposal_digest_changed?: boolean;
  // SSO / OIDC / LDAP / notifications fields are admin-only and optional here.
  oidc_provider_name?: string;
  notifications_enabled?: boolean;
  discord_webhook_url?: string | null;
  generic_webhook_url?: string | null;
  notify_vm_offline?: boolean;
  notify_vm_recovered?: boolean;
  notify_task_failure?: boolean;
}

export interface AuthConfig {
  oidc_enabled: boolean;
  oidc_provider_name: string;
  password_login_enabled: boolean;
  webauthn_enabled: boolean;
}

export interface LoginChallenge {
  mfa_required?: boolean;
  mfa_setup_required?: boolean;
  /** `null` when the second factor is a passkey. */
  challenge_token: string | null;
  methods: string[];
}

export interface TotpEnrollBegin {
  secret: string;
  otpauth_uri: string;
}

export interface WebAuthnCredentialOut {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
  transports: string[] | null;
}

export type McpTokenStatus = "active" | "expired" | "invalidated";
export type RateProfile = "human" | "agent" | "batch";

export interface McpToken {
  id: string;
  name: string;
  owner_id: string;
  owner_username: string;
  allowed_ip: string | null;
  rate_profile: RateProfile;
  created_at: string;
  last_used_at: string | null;
  expires_at: string;
  status: McpTokenStatus;
}

export interface McpTokenCreated {
  id: string;
  name: string;
  allowed_ip: string | null;
  rate_profile?: RateProfile;
  token: string; // plaintext, shown once
  expires_at: string;
}

export interface ActionSpec {
  name: string;
  label: string;
  description: string;
  param?: { name: string; placeholder: string };
}

// Client-side mirror of the hub whitelist catalog (UI affordance only; the hub
// validates authoritatively).
export const ACTION_CATALOG: ActionSpec[] = [
  { name: "status", label: "Status", description: "Host & worker status (uname)" },
  { name: "metrics", label: "Metrics", description: "Load average snapshot" },
  {
    name: "restart_service",
    label: "Restart service",
    description: "systemctl restart <service>",
    param: { name: "service", placeholder: "e.g. nginx" },
  },
  {
    name: "list_upgradable_packages",
    label: "List upgrades",
    description: "apt list --upgradable",
  },
  { name: "apt_upgrade", label: "Apt upgrade", description: "apt-get -y upgrade" },
];
