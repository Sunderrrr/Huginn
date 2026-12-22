# Architecture

Huginn is a hub-and-spoke system for managing a fleet of Linux and Windows machines, called VMs in the API and the schema. Browser automation runs on Linux workers only.

```text
     AI agent (MCP client)                    Browser
            │ per-user MCP token                 │ JWT (session epoch)
            ▼                                    │
     ┌─────────────┐  service token +            │
     │  mcp-rs     │  X-MCP-On-Behalf-Of         │
     └──────┬──────┘                             │
  ══════════╪══ trust boundary: TLS proxy chain ═╪═════════════════
            ▼          front proxy               ▼
     ┌──────────────────────────────────────────────┐
     │                 HUB (hub-rs)                 │
     │   axum + PostgreSQL · inventory · auth ·     │
     │   tasks · audit chain                        │
     └───────────────────────┬──────────────────────┘
  ═══════════════════════════╪═ trust boundary: VM id + per-worker secret
                             │  HTTPS, worker-initiated
        ┌────────────────────┼────────────────────┐
        ▼                    ▼                    ▼
   ┌─────────┐          ┌─────────┐          ┌─────────┐
   │ worker  │          │ worker  │          │ worker  │  local ceiling (root-only file)
   └─────────┘          └─────────┘          └─────────┘
```

The hub is the fleet's control point: whoever controls it controls task
dispatch, but each worker still enforces its local ceiling. Every proxy in the
chain must be declared trusted, or the hub sees the proxy's IP instead of the
client's.

## Components

### Hub (`hub-rs/`)

Rust (axum + SQLx) backed by PostgreSQL. Schema is managed by embedded SQL
migrations (`hub-rs/migrations/`), applied idempotently on startup. It is the
single source of truth:

- **Inventory & lifecycle** — VMs, their state
  (PENDING / ACTIVE / OFFLINE / REVOKED), exec mode, and the browser
  capability gate.
- **Enrollment** — revocable tokens with a lifetime and a use count (both may
  be unlimited unless `auto_approve` is set). Approval is manual unless the
  token was issued with `auto_approve`, which requires a finite lifetime and
  use count. Each enrolled worker receives its own secret. An old auto-approve
  token without both limits enrolls the VM as pending.
- **AuthN/Z** — local (Argon2id), LDAP, and OIDC/SSO users with admin / operator
  / read-only RBAC. Optional 2FA (TOTP + WebAuthn) is supported, and each worker
  gets its own secret. Sessions are revocable server-side: every user-bound
  token carries a per-user session epoch that a logout, a password change, an
  MFA reset or a factor removal bumps. Per-user MCP tokens use a separate
  credential epoch and expire within 90 days.
- **Task queue** — a DB-backed queue routes work to workers. It delivers the
  actions and commands they run, plus the updates they install.
- **Browser automation** — the per-VM capability gate and the Obscura release
  the workers must install (version + per-arch SHA-256), approved by an admin.
  An optional daily check, off by default, proposes newer releases; if no
  version is set at first boot, the hub proposes the latest release.
- **Audit** — a hash-chained log of logins, enrollments, approvals, executions,
  mode toggles and updates. The hub prints the chain head to its standard output
  every 15 minutes, to be stored on another machine.
- **Versioning** — the target worker version and the release-host allowlist
  (SSRF guard for update downloads). Updates are minisign-signed and never
  downgrade without a root-only local exception. Workers embed the release public key
  from `current.pub`; `next.pub` stays empty until a key rotation.

A background sweeper re-queues stuck idempotent tasks, marks other stuck tasks
failed, dead-letters after the retry budget, cancels pending tasks older than
`HUGINN_PENDING_TASK_MAX_AGE_HOURS` (24 by default, 0 disables), and flags
offline VMs. The delay before declaring a task lost follows that task's own
timeout. A task older than that limit is also refused at claim time. Each sweep
step is isolated so a panic is logged and the following steps keep running. Due
schedules claim their run marker in the same transaction as their tasks and
audit rows. A failure on one VM rolls back only that VM. Re-enabling a schedule
or changing its cron expression restarts the next-run base clock. An
`all_active` schedule logs and audits the offline VMs it skips. A short hub
outage still catches up one missed run. Actions that write both a row and an
audit entry use one transaction, with the audit lock taken last, so a failed
audit rolls the action back.

### Worker (`worker-rs/`)

A single Rust binary: static (musl) on Linux, installed as a systemd service, or an
`.exe` on Windows, installed as the `HuginnWorker` service. It **pulls** work
from the hub with outbound HTTPS requests only, so it works behind NAT, runs the
work locally and reports the result. The worker opens no network port. During a
browser task, the engine listens only on a random loopback address in
`127.64.0.0/10` for that task.

A root-only local file (`worker.json`, default `/etc/huginn/worker.json` on
Linux and `C:\ProgramData\Huginn\worker.json` on Windows) caps the exec mode
(`max_exec_mode`) and the browser's private-network access
(`browser_allow_private_network`). The hub can lower them but never raise them.
New installations default to `whitelist`; a worker installed before
`max_exec_mode` existed adopts the first exec mode received from the hub after
the update as its ceiling. The dashboard shows the hub's exec mode, so it can
display a wider mode than the worker's local ceiling.

It also drives the **Obscura** headless browser for browser tasks: it spawns
the engine locally, speaks CDP to it, and reports each step's output. The engine
runs per task as a sandboxed transient systemd unit under a dynamic unprivileged
user, with private networks blocked by the kernel and loopback allowed only for
the task's own address. Systemd, cgroup v2 and the BPF network filter are
required; without them the task fails. The engine is installed on demand under
`/opt/huginn/obscura/<version>/` and never embedded in the worker binary.

### MCP server (`mcp-rs/`)

A thin Rust MCP façade over the hub's REST API, exposing tools for an external AI
agent. It holds no business logic and never contacts workers directly. It
authenticates with a service token plus a per-user MCP token on every call, in
HTTP and in stdio, and acts as the token owner with the role capped at
`operator`. Admin-only operations require a human session in the dashboard.
Token lifetimes are 1 to 90 days (default 90), and any credential change revokes
tokens while a simple logout does not. Rate profiles (`human`, `agent`, `batch`)
apply per token, with a per-VM cap and a global cap in addition.

### Dashboard (`dashboard/`)

React SPA (Vite + TypeScript). It calls the hub **same-origin** (relative
`/api`), so no hub URL is baked in and no CORS is needed, provided the reverse
proxy routes `/api` to the hub on the dashboard's host.

## Communication model

The worker is the connection initiator:

1. **Heartbeat** (`POST /api/worker/heartbeat`): liveness, installed worker
   version, OS info, the VM's own address, the installed Obscura version and the
   local `max_exec_mode` ceiling. The hub replies with the target version, the
   VM's exec mode and the allowed release domains.
2. **Long-poll** (`GET /api/worker/tasks/next?wait=N`, capped at 25 s): claims
   the VM's oldest pending task (row-locked in PostgreSQL), or returns `null`
   when the wait expires.
3. **Result** (`POST /api/worker/tasks/{id}/result`): submits the outcome
   (size-capped; a replayed result does not change the task state).

Because workers dial out, only the hub, or the TLS proxy in front of it, needs
an inbound port.

## Task lifecycle

```text
pending ──claim──▶ dispatched ──result──▶ succeeded | failed | timeout
   │                    │
   │                    ├── sweeper (idempotent, budget left) ──▶ pending
   │                    ├── sweeper (idempotent, budget spent) ──▶ dead_letter
   │                    └── sweeper (other tasks) ──▶ failed
   └──▶ cancelled
```

Authorization is checked twice: when the task is queued, and again inside the
claim transaction (VM state, `browser_enabled`, exec mode, custom action
validity and tags, schedule state and target, creator still active with access
to the VM). Internal task authors and schedules are verified too. A task refused
at claim becomes `cancelled` with its reason and a `task_cancelled` audit event.
Revoking a VM cancels its pending tasks in the same transaction. A task that is
not idempotent is never run twice. `TaskStatus` also defines `running`; no
current hub code path writes it.

## Browser automation

```text
dashboard / MCP agent
        │  POST /api/vms/{id}/browser  {steps}
        ▼
     HUB  ── validates the steps (action, fields, caps) ──▶ queues a `browser` task
        │
        ▼  (the worker long-polls it)
     WORKER ── spawns `obscura serve` in a transient systemd unit
        │     speaks CDP (a minimal client, no browser SDK)
        ▼
     OBSCURA ── the page runs ──▶ screenshots / PDF / text back to the hub
```

Each step's output is one line (`step 3 (click): #button`), captures ride as
`data:` URLs in the task stdout. The engine is per-task: it is started, used
and killed with the task, so nothing is left listening after it.

## Design decisions and accepted risks

| Decision | Consequence | Details |
|---|---|---|
| The hub prints an audit anchor to its standard output every 15 minutes. Storing it elsewhere is the operator's job. | Without stored anchors, a full rewrite of the chain in the database is not detected. With them, a direct database rewrite is detected only for rows older than the last stored anchor, and not at all by an attacker who also controls the anchor host. Rows written before migration 0013 do not protect their timestamp. | [security.md](security.md#auditability) |
| The Obscura release is trusted on first download from its upstream GitHub project, then pinned by an admin. | Huginn verifies that the binary matches the pinned digest, not that upstream is honest. | [browser.md](browser.md) |
| Worker releases are signed with minisign; two public key slots (current and next) are embedded. | `current.pub` holds the project public key and `next.pub` is empty until a rotation, so a lost private key means running the installer again on each host. A stolen current key can sign updates until every worker runs a release that drops it. | [deployment.md](deployment.md) |
| Each browser task runs the engine in a transient systemd unit with its own random loopback address in `127.64.0.0/10`, the only loopback address it may use. | A compromised engine can reach a VM service listening on `0.0.0.0` through that address. A service bound to `127.0.0.1` stays unreachable. Private LAN access is a root-only local opt-in. | [browser.md](browser.md#security-model) |
| A worker enforces a local exec-mode ceiling (`max_exec_mode`) in its root-only `worker.json` and reports it in every heartbeat. | New installs default to `whitelist`. A worker installed before the ceiling existed adopts the first mode received from the hub after the update. The dashboard shows the requested mode alongside the local limit and the stricter effective mode. The reported value is informational and never used to authorize a task. | [enrollment.md](enrollment.md#local-execution-ceiling-max_exec_mode) |

## Data model

See [hub-rs/src/models/](../hub-rs/src/models/). Key tables:

| Table | Holds |
|---|---|
| `users` | password hashes, encrypted TOTP secrets, `session_epoch` (session revocation) and `credential_epoch` (MCP token revocation) |
| `enrollment_tokens` | HMAC of each token, use count, expiry, `auto_approve` flag |
| `vms` | inventory, exec mode, the worker-reported `max_exec_mode`, `browser_enabled`, and the engine version the worker reported |
| `tasks` | the queue: one row per unit of work |
| `audit_log` | versioned hash-chained event log (the application has no update or delete path) |
| `audit_chain_head` | expected row count, last id and last hash of the audit chain |
| `mcp_tokens` | per-user MCP tokens (HMAC-hashed), optional IP/CIDR pin, expiry, credential epoch, revocation |
| `settings` | a single row: target worker version, approved Obscura release (version + per-arch SHA-256), MFA and OIDC policy, backup encryption settings |
| `user_vm_access`, `tags`, `vm_tags` | who sees which VM, and the labels used to scope custom commands |
| `scheduled_commands`, `mfa_backup_codes` | schedules, and the hashed single-use 2FA backup codes |
| `webauthn_credentials`, `webauthn_challenges` | passkeys and their short-lived challenges |
| `custom_actions`, `custom_action_tags` | admin-defined fixed-argv commands and the tags that scope them |

## See also

[security.md](security.md) · [auth.md](auth.md) · [mcp.md](mcp.md) · [browser.md](browser.md) · [enrollment.md](enrollment.md) · [deployment.md](deployment.md)
