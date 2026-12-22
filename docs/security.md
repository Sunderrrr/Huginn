# Security

Huginn executes commands on remote machines. Treat it as privileged
infrastructure: lock down the hub, use TLS, and keep the audit log.

## Threat model (summary)

- The hub is the trust anchor and must be deployed behind TLS with strong secrets.
- Workers are semi-trusted: they only ever run what an authenticated principal
  asked for, and only after approval. Approval is manual by default. An admin may
  issue an `auto_approve` enrollment token for unattended/bulk provisioning, which
  deliberately trades that human gate for convenience — such a token lets anyone
  holding it add a live worker, so it must expire within 7 days, carry a mandatory
  use limit, be kept secret and be revoked after use. Tokens without both limits
  leave the VM pending instead of auto-approving it.
- The MCP server is a trusted façade authenticated by a service token and a
  per-user MCP token. A service token alone is refused; the MCP acts **on
  behalf of that token's user with their role capped at operator** — every such
  action is attributed to the user in the audit log.

## Controls

### Authentication & authorization
- **Every** endpoint requires authentication. There is no unauthenticated
  execution path. (`hub-rs/src/routes/` — auth extractors on every route group)
- Users authenticate via local Argon2id login, OIDC (SSO), or LDAP/LDAPS.
  JWTs carry the role. The OIDC flow follows the standard authorization-code +
  JWKS-verified id_token spec, but has only been **tested against Authentik** —
  other compliant IdPs should work but are unverified.
- RBAC has three capability tiers:
  - **read-only user** — list/inspect only, and cannot execute.
  - **operator** — run actions and commands, trigger updates, and read the audit
    log (only entries for their accessible VMs, plus their own non-VM user or
    agent rows). Every per-user MCP token is capped here, even an admin's: a
    read-only user's token cannot execute, and an admin's token acts as operator.
  - **admin** (human session only) — control-plane operations: approve or revoke
    VMs, change the exec mode or the browser capability, manage enrollment
    tokens, change settings, and change any token's rate profile. Users create
    and revoke their own MCP tokens from the dashboard.
- **Two-factor authentication** for local accounts: TOTP (with single-use backup
  codes) and WebAuthn **passkeys** (phishing-resistant, passwordless). The
  intermediate post-password "challenge token" is scope-restricted and rejected
  by every business endpoint. Admin 2FA can be enforced. Full details and the
  threat properties are in [auth.md](auth.md).
- The MCP façade authenticates with a service token, which is never enough on
  its own: every call also carries a **per-user MCP token** (HTTP and stdio). The
  hub resolves each token to its owner and applies that user's role, capped at
  **operator**, so an MCP token can never approve VMs, enable unrestricted mode,
  change the release allowlist, or administer the fleet or its own account.
  Users create and revoke their tokens in the dashboard; an MCP principal cannot
  create, change or revoke tokens. Tokens are stored HMAC-hashed and shown once,
  expire within 90 days, and are revoked by any credential change (a simple
  logout does not revoke them). A per-user token is only honoured alongside the
  server-held service token, so a leaked user token cannot reach the hub on its
  own. Tokens may be pinned to an IP/CIDR. The allow-list is checked against the
  client IP resolved by the hub: the last hop of `X-Forwarded-For` when
  `HUGINN_TRUST_FORWARDED_FOR` is enabled, otherwise the direct peer. It is only
  as accurate as the trusted proxies in front of the hub and the MCP server.
- Workers authenticate with their VM id + a per-worker secret on every request.
  PENDING/REVOKED workers are rejected.
- **The worker routes authenticate before they read the payload.** A request
  without valid worker credentials is answered 401 whatever its body, so an
  anonymous caller cannot probe the endpoints or learn what their body got
  wrong.
- **Sessions are revocable.** Every user-bound token carries the per-user
  `session_epoch`, compared with the stored value on every request: access, MFA
  challenge and MFA setup tokens, including the passkey enrollment routes. A
  logout, a password change, an MFA reset or the removal of a factor bumps it
  and kills every token issued before that moment. The role in a token is not
  authoritative: the hub reads the account's role from the database, so a
  tampered claim changes nothing.
- Webhook URLs are masked in `settings_update` audit details.

### Fail-closed configuration
- In production (`HUGINN_ENV=prod`) the hub **refuses to start** if any of
  `HUGINN_JWT_SECRET`, `HUGINN_SECRET_HASH_KEY`, `HUGINN_MCP_SERVICE_TOKEN`, or
  `HUGINN_MFA_ENCRYPTION_KEY` is still a placeholder or shorter than 32 bytes,
  or if `HUGINN_BOOTSTRAP_ADMIN_PASSWORD` is set to a placeholder or a weak
  password (shorter than 12 characters). A placeholder database password is
  refused too. (`config.validate_for_prod`)

### Secrets
- Passwords are hashed with **Argon2id**. High-entropy secrets (enrollment
  tokens, per-worker secrets, TOTP backup codes) are stored as a **keyed
  HMAC-SHA256**, never in plaintext. (`hub-rs/src/security/secret.rs`)
- TOTP secrets need to be reversible, so they are **encrypted at rest** with a
  Fernet-compatible AEAD under a dedicated `HUGINN_MFA_ENCRYPTION_KEY` — kept
  separate from the JWT and HMAC keys so one key's compromise can't both forge
  tokens and decrypt MFA seeds. (`hub-rs/src/security/fernet.rs`)
- All secret/token comparisons are **timing-safe** (`subtle::ConstantTimeEq`).
- The worker writes its credentials file with `0600` permissions.

### Cryptography
- The signing stack uses pure Rust for HS256 tokens (hand-rolled,
  PyJWT-compatible claim order) and Argon2id passwords. OIDC/RS256 and ES256
  id_token verification is backed by `aws_lc_rs`, which compiles a C library
  into the hub binary and needs a C toolchain (`cmake`) at build time.
- The elliptic-curve stack is on `crypto-bigint` ≥ 0.7.6 (the release that
  fixed the constant-time issues of RUSTSEC-2026-0387) — `p256` 0.14 for the
  WebAuthn ES256 path.
- RSA is used only to **verify** WebAuthn RS256 attestations, through the
  `pkcs1v15` feature of `rsa` 0.10 (the release that fixes RUSTSEC-2023-0071).
  The hub never performs RSA decryption. Key sizes follow the crate defaults:
  0.10 requires a modulus of at least 1024 bits and accepts up to 8192 bits,
  where 0.9 had no minimum and accepted up to 4096 bits. Existing 2048 and
  3072-bit passkeys and the previous 4096-bit maximum remain accepted.

### Command injection
- Whitelisted actions map to **fixed argv vectors** executed directly
  (`Command::new(argv[0])` + separated args) — **never** `sh -c`, never string
  concatenation. (`worker-rs/src/exec.rs`, `worker-rs/src/whitelist.rs`)
- Action parameters are validated against a conservative pattern on **both** the
  hub and the worker before they are placed into a separate argv slot.
- Free-form commands use a shell **by design**, but only in the explicit,
  admin-enabled, audited **unrestricted** mode — off by default, per VM. The
  worker also enforces a **local ceiling** in a root-only file (`worker.json`,
  field `max_exec_mode`: `/etc/huginn/worker.json` on Linux,
  `C:\ProgramData\Huginn\worker.json` on Windows, writable only by root or
  Administrators). It runs `min(local ceiling, mode sent by the hub)`, so the
  hub alone, or anyone controlling it, cannot raise a VM above its local
  ceiling. New installations default to `whitelist`; `unrestricted` must be
  chosen explicitly at install (`MAX_EXEC_MODE=unrestricted` on Linux,
  `-MaxExecMode unrestricted` on Windows) or with
  `huginn-worker set-max-exec-mode`. A worker installed before the ceiling
  existed adopts the first mode received from the hub after the update as its
  ceiling. The dashboard shows the mode kept by the hub, so it can display a
  wider mode than the local ceiling.
- **Custom commands** (admin-defined, `custom` exec mode) are also **fixed argv,
  no shell**. They shift one trust boundary deliberately. An admin can now define
  which binary+args run on a VM. The constraints stay tight. Defining them is
  admin-only and audited. Running them is double-gated (VM in `custom`/`unrestricted`
  mode AND carrying one of the command's tags). The worker also refuses them outside
  the mode allowed locally, mirroring the unrestricted gate. There is no
  parameter/shell surface.

### Transport
- TLS is enforced for hub↔worker traffic in production (`HUGINN_REQUIRE_TLS`).
  The worker refuses plaintext unless `allow_insecure` is set (dev only).

### Updates / SSRF
- Update downloads are restricted to an **allowlist of release hosts**
  (`github.com`, `objects.githubusercontent.com` by default). The host is checked
  on the hub, on the worker, and on **every redirect hop**. Allowlist entries are
  validated (no IP literals, no `localhost`/`.local`/`.internal`), and the
  `repo`/`version` used to build release URLs are pattern-checked.
- Each release's `checksums.txt` lists the version and is **signed with minisign**
  on the maintainer's machine, outside CI. The worker embeds two public key
  slots (current and next) and refuses an update that is not signed by one of
  them, an artifact whose SHA-256 does not match, or a version **lower than its
  own**. `current.pub` holds the public key of this project's releases, and
  `next.pub` stays empty until a key rotation. A fork that publishes its own
  releases must replace `current.pub`. A deliberate
  rollback is allowed only through `allow_downgrade_to` in the worker's
  root-only local file. The swap is atomic and rollback-safe. The host allowlist
  guards against SSRF; the signature guards against a replaced binary.

### Abuse protection
- Execution endpoints are **rate-limited** per principal and reject oversized
  bodies. Stored output is capped. MCP tokens use one of three rate profiles
  (`human`, `agent`, `batch`), and every execution also counts against a per-VM
  cap (`HUGINN_RATE_LIMIT_VM_PER_MINUTE`, default 60) and a global cap
  (`HUGINN_RATE_LIMIT_GLOBAL_PER_MINUTE`, default 600).

### Browser automation
- **Off by default per VM.** An admin arms the capability
  (`PUT /api/vms/{id}/browser-enabled`, audited `toggle_browser`); browser
  tasks are refused with a 403 until then. Operators can run them, read-only
  users never can.
- **Untrusted output.** Text, HTML, evaluated results and captures returned
  through MCP are flagged `untrusted_content`.
- **The engine is installed on the node, never embedded.** An admin approves the
  release (version plus per-arch SHA-256) in the fleet settings; release checks
  only propose. The worker refuses any download that does not hash to the pin,
  and the extraction is strict (no symlink or path escape). The install is
  admin-only and audited.
- **The engine is confined and cannot reach the private side by default.** Each
  task runs the engine in a transient systemd unit under a dynamic unprivileged
  user, with `NoNewPrivileges`, no capabilities, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, `PrivateDevices`, a `@system-service` syscall
  filter, and a cap on memory and task count. Its run time is limited too, and it
  has no access to `/etc/huginn` or the worker state. Systemd, cgroup v2 and the
  BPF network filter are required; a worker without them fails the task and never
  runs the engine as root. The
  kernel blocks private, link-local, CGNAT (`100.64.0.0/10`), cloud metadata and
  loopback addresses, except the task's own random address in `127.64.0.0/10`
  and the allowed DNS resolvers. DNS resolvers are reachable on all their ports.
  A compromised engine can reach a VM service listening on `0.0.0.0` through the
  task address; a service bound to `127.0.0.1` stays unreachable. Private LAN
  access is a root-only local opt-in (`browser_allow_private_network` in
  `worker.json`, set with `huginn-worker set-browser-allow-private-network
  true`); the former environment variable is no longer read. Details in
  [browser.md](browser.md#security-model).
- **No shell, no secrets in argv.** The engine is spawned as a separated argv
  (never `sh -c`) with the CDP token in the environment.
- **The audit records the step count, never the content.** A `type` step can
  carry a password.
- **Nothing survives a task.** The engine and its process group are killed on
  every exit path, and no cookie or storage state is carried over.

### Data retention
- **Finished task content is removed eventually.** The hub clears `stdout`,
  `stderr`, browser captures and browser steps from finished tasks after a
  retention window. `HUGINN_TASK_OUTPUT_RETENTION_DAYS` defaults to 30 days.
  `HUGINN_BROWSER_OUTPUT_RETENTION_DAYS` defaults to 7 days for browser tasks.
  `HUGINN_TASK_RETENTION_DAYS` defaults to 365 days and deletes the finished
  task rows themselves. Set a value to `0` to keep that data forever. A task
  that has not finished is never touched.
- **The audit log is never deleted by retention.** Each cleanup that changes at
  least one row appends one audit entry with the counts only.
- **The first cleanup warns before deleting.** On the first start with this
  version the hub logs how many output rows and task rows match the configured
  windows. The first cleanup waits 24 hours after that start. It then runs every
  hour in batches of at most 500 rows. The task API returns `output_deleted` and
  the dashboard shows "Output deleted" for scrubbed tasks.

### Auditability
- **The audit log is hash-chained**: each row's SHA-256 covers the previous hash
  and the row's fields, and rows written since migration 0013 (hash version 2)
  also commit to their timestamp and hash version. Rows written before that
  migration do not protect their timestamp. The application has no update or
  delete path. Migration 0018 also installs database triggers that reject an
  `UPDATE` or `DELETE` on a row and a `TRUNCATE` of `audit_log`, so direct
  tampering is refused by PostgreSQL. The database owner can still disable
  those triggers, for example with `ALTER TABLE audit_log DISABLE TRIGGER`, so
  this is a defence in depth and not a guarantee against a superuser.
  `GET /api/audit/verify` checks the chain, the row count and its head, stored
  in `audit_chain_head`. Logins, enrollments, approvals, executions, mode
  toggles and updates are recorded.
- **Anchors.** Every 15 minutes, and within 5 seconds after a sensitive event,
  the hub prints `huginn-audit-anchor v=1 rows=<n> last_id=<id> head=<hash>
  at=<RFC3339>` to its standard output. An anchor protects the chain only if it
  leaves the hub. Ship this output to another machine (see the section below).
  This detects a truncated tail and any rewrite of rows older than the last
  anchor, even one made directly in the database. It does not detect a rewrite
  of the rows written since the last anchor, nor an attacker who also controls
  the anchor host.

### Audit anchors

A person who can write to the database can rewrite the whole hash chain. For
this reason the hub also prints **anchors** to its standard output, one plain
line each, at any log level:

```
huginn-audit-anchor v=1 rows=<n> last_id=<id> head=<hash> at=<RFC3339>
```

An anchor gives the number of rows, the id of the newest row and its hash. It
contains no secret. The hub prints one at startup, every 15 minutes, and within
5 seconds after a sensitive event (execution mode, browser, settings, users,
tokens, enrollment, approval, revocation, backup, failed sign-in).

- **Anchors detect** a full rewrite of the chain, a change to a row that an
  anchor covers, and the deletion of such a row.
- **Anchors do not detect** a change made after the last anchor, or a change
  made by a person who controls the machine that stores the anchors.

Send the anchors to another machine over SSH. Run this from `deploy/`, as a
service that restarts when the connection stops:

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod \
  logs -f --no-log-prefix hub \
  | grep --line-buffered huginn-audit-anchor \
  | ssh -T anchor@anchors.example.com
```

On the other machine, limit the SSH key to a command that can only add lines to
the file (`authorized_keys`):

```
restrict,command="tee -a /var/log/huginn-anchors.log >/dev/null" ssh-ed25519 AAAA... anchor
```

Do not send anchors over a clear-text protocol such as syslog on TCP. A person
on the network could change them.

To check the anchors, give the file to the hub container on standard input:

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod exec -T hub \
  /usr/local/bin/huginn-hub audit check-anchors - < huginn-anchors.log
```

The command only reads the database. It compares each anchor with the rows, then
verifies the chain.

| Exit code | Meaning |
|---|---|
| `0` | All anchors match and the chain is intact. |
| `1` | An anchor does not match or is malformed, or the chain is broken. The first bad anchor is printed. |
| `2` | The file has no anchor, or the file or the database cannot be read. |

**After you restore a backup, the anchors that are newer than the backup no
longer match. This is normal. Keep the old file and start a new one.**

### Supply chain and CI
- Every GitHub action is pinned to a **commit SHA**, every container base image
  to a **digest** (Dependabot keeps the digests current), and the worker
  releases to a **SHA-256** manifest signed with minisign (`checksums.txt` and
  `checksums.txt.minisig`).
- `cargo audit` and `npm audit` run on every pull request, and a Trivy scan
  covers the container images and the deployment manifests. The only advisory
  ignored is documented in `.cargo/audit.toml` with the reason it does not apply.
- The workflows themselves are linted (`actionlint`), so a broken gate is
  caught before it silently stops running.
- `main` is protected: a pull request is required, the CI checks are required
  status checks, force-pushes and branch deletions are refused.
- **No personal data.** Nothing that identifies a machine, a network or a
  person may enter the tree, the commit messages or the pull-request
  descriptions — the repository is public. See
  [CONTRIBUTING.md](../CONTRIBUTING.md#no-personal-data-in-the-repository).

## Operational guidance
- Generate real secrets: `openssl rand -hex 32` for `HUGINN_JWT_SECRET`,
  `HUGINN_SECRET_HASH_KEY`, `HUGINN_MCP_SERVICE_TOKEN`, and
  `HUGINN_MFA_ENCRYPTION_KEY`.
- Rotate the bootstrap admin password immediately, and enrol a second factor
  (TOTP or a passkey) — keep `HUGINN_REQUIRE_ADMIN_MFA=true`.
- Keep `HUGINN_REQUIRE_TLS=true` in production and terminate TLS in front of the hub.
- Enable unrestricted mode only when necessary, and review the audit log.
- Rotating `HUGINN_MFA_ENCRYPTION_KEY` invalidates existing TOTP secrets (users
  re-enrol). It does not affect passkeys.

Report vulnerabilities per [SECURITY.md](../SECURITY.md).
