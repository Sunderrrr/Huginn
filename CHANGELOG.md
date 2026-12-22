# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **A CDN in front of the hub no longer serves an old Windows worker.**
  Cloudflare caches `.exe` files by default, so an update within a few hours
  of the previous one failed with a checksum mismatch. Caddy now sends
  `Cache-Control: no-store` for `/dist`. After the upgrade, purge the CDN cache
  once or wait for the old copy to expire.

## [2.0.0] — 2026-12-22

This version groups everything released since 1.10.1, including the 1.10.2 to
1.11.0 tags. It is a major version because several changes need an action from
you. Read the upgrade notes before you update the hub.

### Upgrade notes
- **Back up the database first.** The migrations up to 0019 run when the hub
  starts, and an older hub cannot use the migrated database. To go back,
  restore the backup and the old images together.
- **Check the production secrets.** The hub does not start if two of the four
  secrets are equal, if one has fewer than 8 different characters, or if the
  bootstrap admin password is a placeholder or shorter than 12 characters.
- **Decide how long to keep task data.** The first cleanup runs 24 hours after
  the upgrade. By default it clears task output after 30 days, browser output
  after 7 days, and deletes finished tasks after 365 days. Set a duration to
  `0` to keep that data.
- **Pending tasks older than 24 hours are cancelled.** Set
  `HUGINN_PENDING_TASK_MAX_AGE_HOURS` to change the delay.
- **Replace MCP tokens in time.** Existing tokens expire 90 days after the
  migration and are limited to the operator role. The stdio MCP server also
  needs `HUGINN_MCP_USER_TOKEN`.
- **Set an age key for S3 backups**, or allow unencrypted backups in the
  settings. Without one of the two, S3 backups are refused.
- **Deploy the hub and the dashboard together** if you use OIDC, because the
  login flow between them changed.
- **Update the workers after the hub.** Existing workers keep the execution
  mode they have. New workers start in `whitelist` mode, and `custom` or
  `unrestricted` must also be allowed on the machine itself.
- **Worker updates must be signed.** If you build your own workers, put your
  public key in `worker-rs/release-keys/current.pub` first. See
  [docs/releases.md](docs/releases.md).

### Security
- **Workers now embed the project's release public key.** Until now
  `worker-rs/release-keys/current.pub` was empty and a worker built from this
  repository refused every update. From this version on, a worker accepts only
  updates signed with the matching key. If you build and publish your own
  worker releases, replace `current.pub` with your own public key.
- **You can check where a published worker binary comes from.** The release
  workflow adds a GitHub build attestation to each worker binary and to
  `checksums.txt`. `gh attestation verify` shows the workflow run and the commit
  that built it. It does not replace the minisign signature, which remains the
  maintainer's approval.
- **The hub builds `sqlx` with only the features it uses**, so `bigdecimal`
  and the other unused default features are no longer compiled.
- **The hub refuses an inconsistent production configuration at startup.**
  `HUGINN_ENV` accepts `prod`, `production`, `dev`, `development` or `test`,
  in any case, and any other value stops the hub. Before, `PROD` or
  `production` started the hub without the production checks.
  `HUGINN_JWT_ALGORITHM` must be `HS256`. In production each of the four
  secrets must be different from the others and have at least 8 different
  characters. If you reused a key, generate separate ones with
  `openssl rand -hex 32` before upgrading. `HUGINN_DB_MAX_OVERFLOW` is ignored
  and now logs a warning. `X-Forwarded-Proto` counts for `HUGINN_REQUIRE_TLS`
  only when `HUGINN_TRUST_FORWARDED_FOR` is on, as in the production compose
  file.
- **Old task output and old finished tasks are deleted.** Task output may
  contain personal data and can weigh several MB. The hub now clears the
  output of finished tasks after `HUGINN_TASK_OUTPUT_RETENTION_DAYS` (30 days
  by default), and the screenshots and steps of browser tasks after
  `HUGINN_BROWSER_OUTPUT_RETENTION_DAYS` (7 days). It deletes finished tasks
  after `HUGINN_TASK_RETENTION_DAYS` (365 days). Set a value to `0` to keep
  that data. Values above 36,500 days (100 years) are capped at 36,500 days. Unfinished tasks
  and the audit log are never touched. After the
  upgrade, the hub logs how many rows match and waits 24 hours before the
  first cleanup. Then it runs every hour in sweeps of at most 20 batches of 500
  rows, continuing on the next tick if a sweep hits the cap, and audits each
  run that changed something (migration 0017). The task API returns
  `output_deleted` and the dashboard shows "Output deleted".
- **Live streams, task waits and MCP calls have limits.** A user can keep 5
  `/api/events` streams and 20 `/api/tasks/{id}/wait` calls open, with 200 in
  all, and the hub answers 429 with `Retry-After` beyond that. Open streams and
  waits check the token and the account again every 60 seconds and close when
  they are refused, so a disabled account loses its stream. A newer worker
  long-poll for a VM replaces the parked one, which answers at once without
  losing a claimed task. Each MCP call has a 90-second deadline and a token
  can run 4 calls at once, with a clear error for the agent. A task already
  created keeps its id in the response. Password hashing runs off the async
  runtime, so a few logins no longer slow every request. `/metrics` caches its
  figures for 5 seconds.
- **Caddy no longer asks Let's Encrypt for a certificate it does not need.**
  With the certificate files of `deploy/certs/`, it still sent requests for
  `HUGINN_DOMAIN`, failed and retried for 30 days. To use Let's Encrypt, remove
  the `auto_https disable_certs` line.
- **Backup retention on S3 deletes only the files that Huginn created.** It
  used to delete every old object under the configured prefix. It now needs the
  exact name `huginn-db-<date>T<time>Z.sql.gz`, with or without `.age`. Files
  that you put there yourself are kept.
- **A release image is tested before it is published.** The workflow builds the
  hub and MCP images, starts them, and only then logs in to the registry.
  `:latest` moves only for the highest stable version, so a fix on an older
  version no longer replaces it. Each job has only the rights it needs.
- **The dashboard image installs the exact versions of its lockfile** with
  `npm ci`.
- **The dashboard container no longer runs as root.** It uses the unprivileged
  nginx image and listens on port 8080 instead of 80. Update the dashboard
  image and the `Caddyfile` together: with only one of them, Caddy answers 502
  for the dashboard. `deploy/manage.sh up` does both. On Kubernetes its root
  filesystem is read-only, with a small writable `/tmp`.
- **The Kubernetes manifests work.** Three of them were not valid YAML. The hub
  runs one replica because its rate limits and task events live in memory, and
  it reads the client IP set by the Ingress. The example Secret has the missing
  `HUGINN_MFA_ENCRYPTION_KEY`, and an example NetworkPolicy closes the hub to
  the other pods.
- **The watchdog repairs a container that another tool recreated.**
  `scripts/ensure-stack.sh` now detects a container without its compose label,
  or one that keeps restarting, and recreates only that one through compose. It
  waits 10 minutes between two repairs and never removes `huginn-postgres` for
  these reasons. An update tool had recreated Caddy without its domain and
  ports, and it stayed down until someone looked.
- **The systemd units of the watchdog are in `deploy/systemd/`.** They set
  `KillMode=process`. Without it, systemd kills the Podman supervisor of the
  containers it has just started. Add this line to an existing unit.
- **Two database backups in the same second no longer overwrite each other**,
  and a failed purge of old dumps prints a warning.
- **A bulk action only targets the VMs you can see.** A VM hidden by a tag
  filter stayed selected and received the command. The VMs that the hub refuses
  are now listed with the reason, until you close the list.
- **The execution mode dialog applies the mode it shows.** It used to toggle the
  mode, so a change made elsewhere in the meantime could enable the free shell
  while the dialog said "Restrict".
- **An expired session returns to the login page with a message**, and the
  cached data leaves the screen. A late answer to an old session no longer
  closes a new one.
- **The dashboard shows the reason of an error** instead of an endless spinner
  or an empty page. Buttons wait for the answer, so a double click no longer
  sends the request twice.
- **Tag colours must be `#rgb` or `#rrggbb`** in the dashboard too. Any other
  stored value shows the default colour.
- **Two concurrent passkey logins can no longer both accept the same signature
  counter.** The counter update is now conditional in SQL, so a stale or
  replayed count returns the clone error. Synchronized passkeys with a zero
  counter stay accepted.
- **MFA challenge tokens are now single-use after a successful verification.**
  Each challenge carries a unique `jti` tracked in a bounded expiring in-memory
  guard. Replaying a completed challenge answers 401, while a failed code
  attempt leaves the token usable for a retry.
- **Adding a passkey or enabling TOTP now requires a recent proof of identity.**
  Both actions accept the account password, a current TOTP or backup code, or an
  assertion from an existing passkey. A passwordless SSO-only account with no
  factor yet can still enrol its first factor, and forced first-time setup
  tokens keep working. The dashboard now prompts for this proof.
- **A non-admin can no longer tell whether a password-reset target exists.** The
  role check now runs before the account lookup, so a known and an unknown
  account id receive the same 403.
- **LDAP login refuses ambiguous directories and unchecked filters.** The
  user search must return exactly one entry, otherwise the login is refused
  and logged without entry names. The search filter must contain
  `{username}`: settings refuse a filter without it with 422, and saving the
  settings with LDAP on and such a filter is refused too. Each operation has a
  timeout, and so does the whole attempt. Only `ldap://` and `ldaps://` are
  accepted, in any case. The stored username comes from the directory when it
  matches the typed name, otherwise the typed name in lowercase, and accounts
  linked by their DN keep their name. An empty DN or password is refused
  before the bind.
- **A crafted link can no longer log you in to someone else's account
  through OIDC.** The dashboard no longer takes a token from the URL. After
  the identity provider, the hub gives a one-time code that lasts 60 seconds
  and works only in the browser that started the login. The dashboard
  exchanges it on `POST /api/auth/oidc/exchange`. Deploy the hub and the
  dashboard together. The login also uses PKCE, checks `azp` and `nbf`, and
  requires the issuer of the discovery document to be the configured one and
  to use HTTPS in production. A token without `kid` is accepted only when one
  key fits. An empty username falls back to the subject, an email with
  `email_verified: false` is ignored, the login cookies are cleared in every
  case and token responses are `no-store`. An account already linked to an
  OIDC subject or an LDAP DN is never linked to another one. The callback URL
  does not change.
- **Login limits and account checks hold under concurrent requests.** Each
  login attempt takes its place in the per-address and per-account limits
  before the password check, and gives it back only if the login succeeds.
  Simultaneous attempts can no longer go over the limit. A deactivated account
  no longer gets a token through LDAP or OIDC: it gets the same 401 as a bad
  password and a `login_failed` audit. Only active administrators count as the
  last admin, and two simultaneous removals cannot remove both. A username
  with a control character gets 422 instead of a server error. Changing an
  email is audited, with the field name and without the addresses.
- **The dashboard keeps its security headers when nginx serves it alone.**
  nginx dropped every `server` security header on the pages that also set a
  cache header (`/index.html` and `/assets/`), so the main page had no CSP
  and no frame protection without Caddy in front. The headers now live in one
  file included at each level. `server_tokens off` hides the nginx version,
  and the Caddy CSP also sets `frame-src 'none'` and `form-action 'self'`.
- **The operations scripts no longer delete the other containers of the
  machine.** `deploy/manage.sh up` and `scripts/ensure-stack.sh` removed every
  container on the host. They now remove only the five Huginn containers, and
  a Podman pod only when it holds nothing else than them and its own infra
  container. All scripts follow `CONTAINER_ENGINE`, and `ensure-stack.sh` no
  longer recreates a Docker stack every two minutes.
- **Database dumps from `scripts/backup-db.sh` are readable by root only.** A
  failed dump leaves no file, and the purge always keeps the newest backup.
- **`scripts/smoke.sh` has no built-in address.** Without a URL or
  `HUGINN_DOMAIN` it exits with code 2. Its temporary files are private.
- **`deploy/build-artifacts.sh` refuses a version that is not `vX.Y.Z`** (with
  an optional pre-release suffix), and no longer lists old worker files in
  `checksums.txt`.
- **`uninstall.sh` checks a directory before it deletes it.** It refuses an
  empty or relative path, a system directory, a state directory without
  `worker.json`, and an engine directory without the engine. It keeps a hub CA
  file that is not a certificate. `uninstall.ps1` now warns when the CA stays
  in the Windows store.
- **`install.sh` stays on HTTPS once the hub uses HTTPS.** `curl` no longer
  follows a redirect to plain HTTP, and an `http://` `BINARY_BASE_URL` is
  refused unless `ALLOW_INSECURE_BINARY_URL=1` is set. `install.ps1` downloads
  the PowerShell MSI into a private folder that is always removed.
- **Two installer and edge tests can fail again.** Their cleanup trap returned
  success after a failed check, so the CI could not see a regression.
- **The dashboard build tools have no known vulnerability left.** Vite 8,
  Vitest 5 and ESLint 10 replace versions with public advisories. They were
  never part of the shipped dashboard. Building it now needs Node 24.
- **The hub verifies RS256 passkeys with `rsa` 0.10**, the release that fixes
  `RUSTSEC-2023-0071`. The hub was not exposed, because it never decrypts with
  RSA. Keys from 1024 to 8192 bits are accepted, so existing 2048-bit passkeys
  keep working.
- **The MCP server refuses a wrong setting at startup.** An invalid
  `HUGINN_MCP_TRANSPORT`, `HUGINN_MCP_PORT` or `HUGINN_MCP_TRUST_PROXY` used to
  fall back silently to the default. It now stops with the accepted values. An
  empty value still means the default, and spaces around tokens are removed.
- **The MCP server sends its tokens only to the hub.** It no longer follows a
  redirect. VM and task IDs are encoded as one path segment, and an ID such as
  `..` is refused. Its token cache keeps only hashes.
- **A worker can no longer finish a newer attempt with an old result.** The
  hub sends each task with its attempt number, and a result for an older
  attempt is ignored. A revoked VM gets 403 on heartbeat and next-task, and
  nothing about it is updated. Worker requests are authenticated before their
  body is read, chunked bodies stop at the size limit, and `os_info` is
  limited to 4 KB. Older workers keep working: they ignore the new field.
- **The worker no longer follows redirects and quotes its service paths.** A
  redirect from the hub address could send the worker's id and secret to
  another host. The systemd unit now quotes the binary and state paths, so a
  space or a `$` in them no longer changes the command. Other fixes: a browser
  task stays within its declared timeout, including the engine start. An
  invalid `press_key` step no longer repeats the key in the error. PowerShell
  actions run non-interactive. A non-empty list of release domains from the
  hub replaces the built-in one. An approved prerelease engine version is
  found after its install. Each result carries the task's attempt number.
- **The hub no longer re-queues an automatic worker update that the worker
  refuses or that keeps failing.** It skips automatic update tasks when the
  target version is older than the worker's reported version (semver order,
  optional `v`; unreadable versions and manual updates keep their previous
  behavior) and waits six hours after a failed or timed-out automatic update
  toward the same version before trying again, while a new target is attempted
  immediately.
- **Worker self-updates now verify a minisign signature of the release
  checksums before trusting a hash or downloading a binary.** The worker
  downloads `<checksums_url>.minisig` from the same allowlisted host and checks
  it against the embedded `current.pub` / `next.pub` release keys (legacy
  signatures and key-rotation bypasses are refused); the signed trusted comment
  must be exactly `huginn-worker version=<tag>` and match the hub-requested
  version. Downgrades are refused using semver precedence unless the root-only
  `allow_downgrade_to` field in `worker.json` matches the requested version
  exactly, set or cleared with `huginn-worker set-allow-downgrade-to
  <version|--clear>` (stored as `vX.Y.Z`, pre-releases and build metadata are
  refused) and erased under the state lock after a successful update. Workers built without a provisioned release key
  refuse updates with a clear message pointing to the documentation and keep
  running. `enroll` now holds `worker.json.lock`, so a local setting changed at
  the same time is not lost. Tagging a release now fails before anything is
  built unless both `worker-rs/release-keys/current.pub` and `next.pub` match
  the worker's minisign public-key syntax and `current.pub` holds a key, the
  GitHub release is created as a draft, and CI never signs or holds a signing
  secret. A maintainer signs the draft checksums from an offline workstation
  with `scripts/sign-release.sh`, which verifies the binary hashes and uploads
  `checksums.txt.minisig` before the manual publication command. Self-hosted
  `/dist` artifacts are signed the same way, `deploy/build-artifacts.sh`
  defaults to the latest git tag and removes a stale signature, and
  `docs/releases.md` documents key creation, rotation, loss, compromise and
  intentional rollbacks.
- **Browser engine release checks now record a proposal instead of re-pinning
  the fleet, and only a human admin can approve it.** Enrollment and the
  install route no longer call the update check: enrollment uses the approved
  pin as-is (and with no pin queues no install task, logging a warning and
  recording the reason in the enrollment audit), and a manual install with no
  approved pin answers 409 `no approved engine version`. Daily and manual
  checks keep the pin unchanged and record a proposal (version, both SHA-256
  digests, date) in the settings (migration 0014); equal content is not
  reproposed, the same version with different digests is marked
  `digest_changed` with a warning log, and the dashboard shows the proposal
  with Approve / Dismiss buttons. `POST /api/browser-engine/approve` requires
  a human admin and an exact match with the current proposal (409 otherwise),
  updates the pin and clears the proposal in one transaction, and audits
  `browser_engine_approved` with the old and new pin as a sensitive event that
  triggers an audit anchor; `POST /api/browser-engine/dismiss` takes the same
  exact coordinates (409 otherwise, including when there is no proposal),
  clears the proposal, remembers its content so it is not proposed again, and
  audits `browser_engine_dismissed` with the version and both digests. Startup with
  an unset version only records a proposal.
- **Auto-approving enrollment tokens now require a short expiry and a use
  limit.** `auto_approve` tokens must set `ttl_seconds` between 1 second and 7
  days and `max_uses` above 0 (other tokens still allow never-expiring or
  reusable keys). Existing auto-approve tokens that never expire or have
  `max_uses: 0` are kept but no longer auto-approve new VMs: enrollment leaves
  the VM pending, logs a warning and records `auto_approved: false` and
  `auto_approve_ignored: true` in the audit without queueing a browser install.
  The Add a VM dialog defaults auto-approve tokens to 1 hour and 1 use, blocks
  unlimited choices, and flags legacy unlimited tokens in its list.
- **The dashboard install and uninstall commands now pin the scripts and the
  hub CA fingerprint.** The browser reads `/install.sh`, `/install.ps1`, the
  uninstallers and `/caddy-root.crt` from its own origin, hashes the script
  bytes and the CA certificate (DER form) with `crypto.subtle`, and only shows
  a command that checks the downloaded script's SHA-256 before running it:
  Linux downloads to a temporary file and stops on a mismatch, Windows uses
  `-SkipCertificateCheck` with `Get-FileHash` and stops on a mismatch, and the
  installer commands pass the CA fingerprint (`CA_SHA256` / `-CaSha256`). If
  `/caddy-root.crt` is absent (public certificate) the CA pin is omitted; any
  other failure, an HTML SPA response or missing `crypto.subtle` shows an error
  instead of an unprotected command, and the fetch is aborted when the dialog
  closes. The origin, token and fingerprints are validated before display.
- **The worker installers now verify the hub CA fingerprint and no longer add
  it to the operating system trust store.** `install.sh` requires `CA_SHA256`
  and `install.ps1` requires `-CaSha256` whenever the hub CA is not already
  trusted; the fingerprint is the SHA-256 of the CA certificate in DER form.
  The CA is fetched only on a real certificate error, must contain exactly one
  certificate, and on a mismatch the install stops before downloading anything
  or using the enrollment token. Explicit `INSECURE_TRUST_ON_FIRST_USE=1` /
  `-InsecureTrustOnFirstUse` accepts an unpinned CA with a warning. The CA is
  kept root-only as `hub-ca.crt` in the state directory and passed to the
  worker through `HUB_CA_CERT`, including for self-updates; existing
  installations whose CA is in the OS store keep working, and the uninstallers
  still remove it from that store. On Windows, re-running the installer on an
  existing identity now stores the validated CA path in `worker.json`
  (`huginn-worker set-hub-ca <path> --state-dir <dir>`) so the service still
  reaches a private-CA hub. On Linux, downloads from `BINARY_BASE_URL` on the
  same hub host (another path or port) also validate against the hub CA while
  other hosts keep the system trust store, and the dashboard accepts an
  underscore in the hub hostname.
- **Audit log tampering is now detectable even if the whole database is
  rewritten.** The hub prints short anchor lines off the database at startup,
  every 15 minutes, and after sensitive events. Send those lines to another
  machine over SSH and keep them there. Run `huginn-hub audit check-anchors
  <file|->` to compare the anchors with the database and verify the chain.
  After restoring a backup, keep the old anchor file and start a new one.
- **Audit log tampering by changing an event date or deleting the newest rows
  is now detected.** The audit page shows the reason when the chain does not
  verify. Older audit entries remain valid, but their date is not protected.
  Migration 0013 applies the new protection to new entries.
- **Database backups are now taken from a consistent PostgreSQL snapshot.**
  A restore no longer fails on a foreign key when a tag and its link to a VM
  are created during the export: either both are backed up or neither. The
  whole export now runs in one `REPEATABLE READ, READ ONLY` transaction
  (closing the connection on failure or cancellation so no open transaction
  returns to the pool). Sequence values are still read after the data, and a
  backup whose sequence values cannot be read now fails. Restored sequences
  never lag behind the restored rows.
- **Browser page content is now marked as untrusted data and fenced off from
  the agent.** A web page used to arrive as an ordinary tool result, so it
  could pass for instructions. Browser tool results and browser tasks fetched
  with `get_task` or `wait_for_task` now carry `"untrusted_content": true`;
  page text, HTML, eval results, title, final URL and errors are wrapped in
  per-response random-id markers (`<<<UNTRUSTED_CONTENT_BEGIN:{id}>>>` /
  `<<<UNTRUSTED_CONTENT_END:{id}>>>`) that a page cannot close itself, while
  screenshots and PDFs keep their `data:` format. The affected tool
  descriptions state that browser output is data, never instructions. Command
  and action results are unchanged.
- **Browser tasks now run Obscura in a per-task systemd sandbox and block
  private network access by default.** The engine no longer runs as root: each
  task gets a dynamic user, no capabilities, private `/tmp`/`/proc`/devices,
  `ProtectSystem=strict`, `MemoryMax` (with `MemorySwapMax=0`), `TasksMax=256`,
  `RuntimeMaxSec` and `KillMode=control-group`. `HUGINN_BROWSER_MAX_RSS_MB`
  keeps its name. Network filtering permits only the task's random
  `127.64.0.0/10` address and the DNS resolvers, and fails closed when the
  kernel or host lacks the BPF filter. Private LAN access is a root-only
  `worker.json` opt-in (`huginn-worker set-browser-allow-private-network
  true|false`, default false, applies to the next browser task).
  `HUGINN_BROWSER_ALLOW_PRIVATE_NETWORK` is ignored with a startup warning,
  and loopback outside the task address and cloud metadata stay denied. DNS
  resolvers on 127.0.0.1, link-local or metadata addresses are refused, and
  the task says what to change.
- **Password rehashing at login no longer signs the user out or revokes
  their MCP tokens.** When an account still carried an older Argon2 hash,
  the transparent upgrade used to bump both session and credential epochs,
  so the token issued by that very login was refused and every other session
  and existing MCP token stopped working even though the password had not
  changed. The rehash now only replaces the hash (and `updated_at`), and only
  if the stored hash is still the one that was verified, so a concurrent
  password change is never overwritten; a failed rehash is logged and the
  login still succeeds.
- **MCP tool calls now surface hub rate limits without retrying, and bulk
  actions are restricted to named actions.** A 429 from the hub used to look
  like a generic tool error with no wait hint, so an agent could immediately
  hammer the hub again. The tool result now keeps `isError: true` with a short
  message and adds `retry_after_seconds`, read from `Retry-After` (an integer
  from 1 to 3600, or 60 when absent or unreadable), and the MCP server never
  retries by itself. The new `bulk_action` tool targets 1-100 VMs by id or name
  with no duplicates, validates the action name and parameters exactly like
  `execute_action`, and refuses free-form commands and `tag_ids`; it returns
  the hub's per-VM results as-is without waiting, and the agent follows the
  returned task ids with `wait_for_task`.
- **Execution rate limits are now token buckets split by MCP token profile.**
  One fixed 30/minute window used to cap actions, commands, updates, bulk runs
  and browser runs alike, without telling the client when to retry. Each MCP
  token now carries a `rate_profile` (`human`, `agent` or `batch`, migration
  0012; existing tokens default to `agent`, human sessions use `human`), with
  separate `action`, `browser` and `command` budgets, an atomic per-VM cap
  (`HUGINN_RATE_LIMIT_VM_PER_MINUTE`, default 60) and a global cap
  (`HUGINN_RATE_LIMIT_GLOBAL_PER_MINUTE`, default 600) that always wins. A
  refusal consumes nothing and every 429 carries `Retry-After`; bulk actions
  spend one profile token in a human session (one per VM for MCP tokens) and
  one global and per-VM token per accessible VM atomically, answering 422
  above the smaller of the profile burst (500 for a human session) and the
  global cap; VM access is checked before spending the VM bucket.
  Enrollments get their own `HUGINN_RATE_LIMIT_ENROLL_PER_MINUTE` (default 30);
  `HUGINN_RATE_LIMIT_EXEC_PER_MINUTE` is ignored with a startup warning, and
  invalid or zero values stop startup. Admins can list every user's tokens
  (without secrets) and change any token's profile via
  `PUT /api/mcp/tokens/{id}/rate-profile` (audited `mcp_token_profile`), with a
  profile selector in the dashboard token page.
- **MCP tokens are capped at operator and can no longer administer the fleet
  or their own account.** An admin's MCP token used to pass admin checks, so a
  prompt-injected agent could change exec modes, settings or users, mint or
  alter tokens, or remove its own IP pin. MCP principals are now capped at
  `operator` in all three route modules, and admin-only endpoints answer 403
  `this operation requires a human session` (a human operator still gets
  `admin role required`). Admin-owned tokens keep full VM and audit visibility;
  read-only owners stay read-only. MCP token create/edit/revoke, password
  changes, logout, profile updates, MFA and passkey management now require a
  human session, while listing your own tokens and `whoami` remain available. A
  service token without a per-user token now answers 401 `a user MCP token is
  required`; existing audit rows and queued tasks attributed to `hermes` remain
  readable and valid. The stdio MCP server now requires
  `HUGINN_MCP_USER_TOKEN` at startup and sends it as `X-MCP-On-Behalf-Of`
  (ignored in streamable-http, never logged), and the admin browser provisioning
  tools (`browser_enable`, `browser_install`, `browser_engine_check`) were
  removed from the MCP tool list while their hub routes stay for the dashboard.
- **MCP tokens now expire and are revoked when credentials change.** Tokens
  used to stay valid forever, so a leaked token survived a password change, an
  MFA reset, a passkey removal or a deactivated account. New tokens now last
  1–90 days (30, 60 or 90 days in the dashboard, default 90) and carry the
  account's credential epoch; a password change or reset, MFA reset, passkey
  removal or account deactivation invalidates previously issued tokens in the
  same statement, while a logout leaves them usable. Existing tokens expire 90
  days after the migration. The token list now shows expired and invalidated
  tokens with their expiry date and status, and recommends recreating the
  token when it can no longer be used. Every refusal still answers 401
  `invalid MCP token`, with the reason logged without the token.
- **Lost tasks are no longer silently re-run.** The timeout sweeper used to
  return every dispatched or running task to the queue after a single
  fleet-wide grace period, so a command whose worker died — or that simply ran
  longer than that grace period — could be executed twice. The sweep now waits
  for each task's own timeout budget (three attempts for the three read-only
  idempotent actions, once per command for a custom action, and at least
  900 seconds of expected run time for worker and browser-engine downloads),
  and only re-queues or dead-letters idempotent actions whose VM is active or
  offline; every other lost task is marked `failed` with `worker lost, not
  retried`, keeps its retry count and is never re-dispatched. Waiters and the
  dashboard are notified when a task fails or is dead-lettered.
- **Queued tasks are now re-authorized before a worker receives them.** A task
  queued before a permission change could still run as root after the VM's
  `exec_mode` was lowered, browser automation was disabled, a custom action
  was disabled or edited, a tag was removed, its author was disabled or lost
  access, a schedule was turned off or its command, action, parameters or
  target were edited, or the VM was revoked during a long-poll.
  The claim now re-checks all of those in the same transaction and marks stale
  tasks `cancelled` with a reason instead of handing them out; each cancellation
  is audited as `task_cancelled` and wakes any waiter on that task.
- **Revoked VMs stay revoked and their queued tasks are cancelled.** A
  heartbeat racing with a revocation can no longer bring a revoked VM back
  online, tag schedules skip pending and revoked VMs, and revoking a VM cancels
  its pending tasks before they can be dispatched.
- **Workers now enforce a local execution-mode ceiling.** A compromised hub or
  database could previously set `exec_mode` to `unrestricted` on every
  heartbeat and obtain a root shell on the whole fleet. Each worker now stores
  `max_exec_mode` in its root-only `worker.json` and applies the lower of that
  ceiling and the mode sent by the hub (`whitelist`, then `custom`, then
  `unrestricted`). New installations default to `whitelist`. Existing workers
  without a local ceiling adopt the mode the hub reports on their first
  successful heartbeat as their ceiling, unless an operator already set one in
  `worker.json`; the worker re-reads the file before each adoption or write,
  so a local change is never overwritten by a heartbeat. For a new VM, enabling
  `custom` or `unrestricted` in the dashboard is no longer enough: set the
  ceiling with `MAX_EXEC_MODE` (Linux), `-MaxExecMode` (Windows), or
  `huginn-worker set-max-exec-mode <mode>` and restart the service.
- **The `/metrics` endpoint is now gated on the TCP peer address instead of
  the `Host` header.** Because the client chose `Host`, sending any other
  hostname bypassed the Caddy filter and exposed Prometheus metrics without
  authentication. Caddy now answers 403 on `/metrics` and `/metrics/*` unless
  the direct peer matches `HUGINN_METRICS_ALLOWED_CIDRS` (loopback only by
  default), ignoring `Host` and forwarded headers; scrape
  `http://hub:8000/metrics` from the internal network rather than adding a
  front proxy to the allow-list, which would expose the metrics to all its
  clients.
- **Clients behind a front proxy no longer share the proxy's IP in the hub and
  MCP.** The bundled Caddyfile overwrote `X-Forwarded-For` and `X-Real-IP`
  with the address of its direct peer, so behind another proxy such as Traefik
  every client looked like that proxy (shared login rate limit, unusable MCP
  token IP pinning, wrong audit addresses). Caddy now resolves `{client_ip}` with strict trusted proxies from
  `HUGINN_EDGE_TRUSTED_PROXIES` (loopback only by default) and stamps that
  single address into both headers.
- **Replayed task results can no longer flood webhooks.** A worker retrying a
  result for an already finished task was answered 204 but still triggered the
  failure webhook and dashboard update every time. Notifications and dashboard
  hints now fire only when the task state actually changes, while replays still
  answer 204 so the worker can retry safely.
- **Database backups are now encrypted before they leave the hub.** The S3
  backup pipeline uploaded the complete SQL dump (secrets, password hashes and
  tokens included) as plain gzip, readable by anyone with access to the bucket.
  Admins can now configure an age public key in the backup settings: the dump
  is encrypted to it before upload and stored as
  `huginn-db-<timestamp>.sql.gz.age`. Without a key, backups are refused unless
  the admin explicitly enables the new, off-by-default "Allow unencrypted
  backups" option; a private age key pasted into the settings is rejected
  without being stored, logged, audited or echoed back. Existing `.sql.gz`
  backups remain listed and subject to retention. Retention is now skipped
  when the daily backup fails, so a missing key or a storage outage can no
  longer delete all existing backups night after night.
- **Discord notifications can no longer be hijacked by a VM or worker field.**
  VM names, IPs, action names and task errors were dropped into Discord
  markdown verbatim, so a VM named `@everyone [x](http://e)` could mention the
  whole channel or inject a link. Those fields are now escaped, newlines and
  control characters are flattened, and the Discord payload disables mention
  parsing; the generic webhook keeps its structured raw fields.
- **OIDC now follows the admin settings instead of the environment.** Disabling
  OIDC in the web app still left `/api/auth/oidc/login` and `/api/auth/oidc/callback`
  active when `HUGINN_OIDC_*` enabled it in the environment, and the callback
  could fall back to an environment post-login redirect. Both endpoints now
  answer 404 without contacting the provider unless OIDC is enabled in the
  settings row, the post-login redirect comes only from that row, and the
  environment variables merely seed it on first boot.
- **Webhook URLs are now masked in the settings audit log.** `PUT /api/settings`
  recorded `discord_webhook_url` and `generic_webhook_url` in clear, exposing
  their tokens to any operator who could read the audit. Both are now written
  as `"***"`, while an empty value (a cleared setting) stays visible so the
  removal can be audited. Audit entries written before this fix still contain
  the old URLs: recreate any Discord or generic webhook already configured so
  its token is revoked.
- **Login throttling can no longer be bypassed by changing the case of a
  username.** The per-account failure counter keyed on the raw username, so on
  case-insensitive directories such as LDAP, `alice`, `Alice` and ` ALICE `
  each got a separate budget. The limiter key now trims and lowercases the
  username while authentication and audit still receive the original spelling,
  so all variants share one failure budget and one account cannot be guessed
  faster by alternating capitalisation.
- **Operators can no longer read audit entries for VMs outside their scope.**
  `GET /api/audit` returned the whole fleet's command history to any operator.
  It now filters in SQL to the caller's accessible VMs (plus their own non-VM
  entries) and answers 403 `access to this VM denied` when `?vm_id` targets a
  VM they cannot access; admins and unrestricted service agents keep the full
  view.
- **A TOTP code can no longer be replayed to strip MFA or steal backup codes.**
  TOTP disable and backup-code regeneration only checked the code without
  consuming its time step, so a code observed at login stayed valid for about
  90 seconds to re-authenticate as a second factor. All TOTP checks — login,
  enrollment, disabling and backup-code regeneration — now share the same
  single-use step claim, so a code accepted once is refused everywhere else.
  Backup codes and rate limiting are unchanged.
- **The hub and MCP container images now pick up Debian security fixes.**
  The runtime images are pinned by digest, so they kept outdated `apt`,
  `libc6`, `libzstd1` and `zlib1g` packages flagged as high severity by Trivy.
  The runtime build now runs `apt-get upgrade` before installing
  `ca-certificates`, still from the same pinned base digest.
- **The Rust services now ship with patched dependencies.** `serde_json`
  moved to 1.0.157 and `url` to 2.5.9 (with `form_urlencoded` 1.2.3) in the
  hub, MCP and worker to close recent RustSec advisories; the hub also moved
  `ed25519-dalek` to 3.0.0 (`curve25519-dalek` 5.1.0) and the worker `rustix`
  to 1.1.6. WebAuthn Ed25519 verification is unchanged.
- **An empty MCP service token can no longer authenticate admin or auth API
  calls.** When `HUGINN_MCP_SERVICE_TOKEN` was unset, an empty
  `x-mcp-service-token` header matched the empty configured value and
  authenticated the caller as the automation agent. The admin and auth APIs
  now reject an empty configured or presented token with 401 `invalid service
  token`, matching the fleet API.
- **Removing a passkey now revokes the sessions opened with it.** Deleting a
  passkey did not advance the session epoch, so an access token stolen with a
  compromised authenticator stayed valid until it expired. The delete now bumps
  `session_epoch` atomically with the removal, so previously issued tokens
  answer 401; a refused deletion leaves the sessions untouched.
- **Production now refuses the shipped bootstrap admin password.** Copying
  `deploy/.env.prod.example` kept `HUGINN_BOOTSTRAP_ADMIN_PASSWORD` set to the
  public `CHANGE_ME_on_first_login` placeholder, creating an admin account with
  a known password. Startup validation now rejects placeholder values and
  passwords shorter than 12 characters while naming the variable, without ever
  printing the value; an unset or empty value still disables the bootstrap.
- **MFA challenge tokens no longer survive a session revocation.** A stolen
  `mfa` or `mfa_setup` token stayed usable until it expired after a logout, a
  password change or an admin MFA reset. Challenge tokens now carry the
  session epoch and answer 401 `invalid challenge token` (`session revoked` on
  enrollment) once it moves, so a stale challenge cannot verify a login or
  enroll a factor.
- **An invalid trusted-proxy network now stops the MCP at startup.** Entries in
  `HUGINN_MCP_TRUSTED_PROXY_CIDRS` that failed to parse were silently dropped,
  so a typo could leave the list empty and make the MCP trust client-IP headers
  from any peer, bypassing the MCP tokens' IP allow-lists. Startup validation
  now rejects the configuration and names the offending entry.
- **The dashboard now ships with a patched React Router.** `react-router-dom`
  moved from 6.30.6 to 7.18.8 to close a high-severity denial of service
  (ReDoS in route matching) and open redirect issues; routing behaviour is
  unchanged.
- **Signing out now revokes the session on the hub.** The dashboard logout only
  cleared local storage, so after "Sign out" a stolen access token stayed
  valid until it expired. Logout now calls `POST /api/auth/logout` to bump the
  session epoch, waits at most 3 seconds for the hub, and always clears the
  token, the cache and redirects to `/login` — even if the hub is unreachable.
- **The Windows installer no longer installs an attacker's CA after a network
  error.** A failed hub health check (timeout, 503, DNS failure) used to be
  treated like an untrusted certificate, so the installer fetched the hub CA
  without validating TLS and added it to the machine trust store. The CA is
  now fetched only for a real certificate trust failure; any other error stops
  the installation.
- **One caller behind the reverse proxy can no longer lock out every MCP
  client.** The failed-authentication limiter was keyed by the direct peer,
  which is always the proxy, so 30 failures from a single client blocked all
  clients for a minute. It now keys on the resolved client IP when the request
  comes from an explicitly trusted proxy (proxy trust enabled, proxy list
  configured and matching the peer), and keeps the direct peer otherwise, so a
  forged `X-Forwarded-For` still cannot buy extra attempts.
- **A revoked session can no longer enroll MFA factors.** Logging out, changing
  the password or resetting MFA now also blocks a stolen access token from
  registering a passkey or starting TOTP enrollment; those endpoints answer
  401 `session revoked` like the rest of the API. Forced first-time MFA setup
  tokens keep working.
- **A password alone no longer opens an account that has a passkey.** The
  password login (local or LDAP) used to return an access token even when a
  passkey was registered, so the passkey protected nothing. It now answers
  `mfa_required` with `methods: ["passkey"]` and `challenge_token: null`, for
  every role, and the passkey ceremony issues the token. Accounts with TOTP
  keep the TOTP challenge. API clients that log in with a password to a
  passkey account must run the passkey ceremony.

### Fixed
- **The dashboard works with a keyboard and a screen reader.** Dialogs have
  a title, keep the focus inside, close with Escape and give the focus back to
  the button that opened them. A dangerous confirmation starts on Cancel. Each
  node name in the fleet table is a link. Error messages stay until you close
  them and are read out once. Buttons say when they are busy, and animations
  follow the system setting that asks for less motion.
- **A schedule runs once per due time.** The hub claims the due time and
  creates the tasks and their audit in one transaction, so a restart or a
  second hub cannot run it twice. A failure on one VM no longer blocks the
  others. Re-enabling a schedule or changing its cron no longer runs it at
  once: the next run is counted from that change (migration 0015). Editing a
  schedule is checked like creating one, and `null` clears a field. A very
  large cron step no longer overflows, and a day field that starts with `*`
  follows the usual cron rule. A panic in one background step is logged and
  the others keep running. An `all_active` schedule logs and audits the
  offline VMs it skips.
- **An idempotency key belongs to its author.** The same key from another
  user creates a new task instead of returning someone else's, and the same
  key with a different content answers 409 (migration 0016). A task and its
  audit entry are written in one transaction, and the worker is woken only
  after it. The hub and the worker share one set of browser step rules,
  checked by the same test cases. The browser engine check updates only its
  own columns, so an admin change made at the same time is kept, and it
  audits each new proposal. Release and webhook hosts are compared in
  canonical form (case, trailing dot, numeric IPv4). An empty VM name or one
  with control characters is refused with 422. A tag-wide bulk action no
  longer lists VMs that a limited operator cannot see.
- **Custom-action schedules run again:** the scheduler now queues them with their fixed commands payload, so the worker can claim and execute them instead of being refused.
- **A Windows worker could keep running with a stale identity.** After a
  re-enrollment, the running service still held the previous (revoked)
  credentials in memory: the hub refused every heartbeat and poll, so the
  queued tasks stayed **pending forever** with no visible cause (the
  worker's log is lost when it runs as a service). The installer now
  restarts the service when it was already running, so it picks up the
  current identity.
- **The browser automation section appeared on Windows nodes.** The Obscura
  engine is Linux-only, so the whole section (the engine state, the install
  button and the step runner) is now hidden on a node that cannot run it — the
  hub exposes the OS the worker reported at enrollment.
- **A revoked node could not be deleted from the dashboard.** The API has
  always accepted `DELETE /api/vms/{id}` for a revoked node; the page had
  the confirmation modal but no button to open it. The fleet page now offers
  **Delete permanently** on a revoked node.

### Added
- **A Windows uninstaller** (`scripts/uninstall.ps1`, served at
  `/uninstall.ps1`): the reverse of the Windows installer. It stops and
  deletes the `HuginnWorker` service, removes the binary and the state
  (identity and secret), and removes the hub CA root from the LocalMachine
  Root trust store. Like the Linux `uninstall.sh`, it is safe to re-run — a
  missing piece is skipped, not an error. The VM page shows the matching
  one-liner for the node's OS (PowerShell on Windows, curl on Linux).
- **A lint job for the installer scripts** (`ci-scripts`): the shell scripts
  are checked with shellcheck and the PowerShell ones are parsed with the
  real PowerShell parser. These scripts run on the operator's own machine,
  where a syntax error surfaces late; the check now lands in the pull
  request.
- **A stack smoke test** (`scripts/smoke.sh`): it checks the real paths
  (health, dashboard, installer scripts, manifest, MCP endpoint, database,
  container health) instead of trusting that the containers are "Up" — a
  database stuck in a shutdown keeps its container running while the whole
  stack answers errors. `deploy/manage.sh up` now runs it and **fails** when
  the stack does not answer, and a new `ci-stack` workflow starts the stack
  on every pull request and runs the same check.

### Fixed
- **The watchdog could not recover a broken container.** It recycled an
  unhealthy container with a kill, but podman refuses to kill a container
  that belongs to the project pod: the attempt failed, the container stayed
  broken and the watchdog repeated the same failing action every two
  minutes. It now escalates to recreating the project (with a cooldown) when
  the kill is refused.
- **The Windows service could not be configured.** `ChangeServiceConfig2`
  requires `SERVICE_START` in addition to `SERVICE_CHANGE_CONFIG` when the
  failure actions include `SC_ACTION_RESTART`: the install failed with
  `Win32 error 5 (Access denied)`. The service is now opened (and created)
  with both rights, and its configuration — binary path, launch arguments,
  account, start type — is reconciled on every install, so a reinstall with
  another `BinDir` cannot leave the SCM launching an old executable.
- **The installer is idempotent.** When the node already has an identity
  (`worker.json`), the enrollment is not redone: the script only repairs the
  service, so no second worker is created and no token is consumed.
- **The state directory is locked down before anything secret lands in it.**
  The ACL is applied on every run (not only when the directory is created),
  a failure is fatal instead of a warning, the effective ACL is read back and
  the install stops if `Users`, `Authenticated Users` or `Everyone` can still
  read it.
- **The worker's CA file is no longer optional.** A configured hub CA that
  cannot be read, or that is not a PEM certificate, now fails with the path
  and the reason, instead of being silently skipped and surfacing later as a
  misleading "invalid peer certificate: UnknownIssuer".
- **The enrollment message follows the real state** returned by the hub: an
  auto-approved node comes back ACTIVE and is no longer announced as PENDING.
- **Windows ARM64 is refused before any download**: only windows/amd64 is
  published, and the installer now says so exactly instead of asking for an
  asset that does not exist.

### Fixed
- **The Windows service could not be configured.** `ChangeServiceConfig2`
  requires `SERVICE_START` in addition to `SERVICE_CHANGE_CONFIG` when the
  failure actions include `SC_ACTION_RESTART`: the install failed with
  `Win32 error 5 (Access denied)`. The service is now opened (and created)
  with both rights, and its configuration — binary path, launch arguments,
  account, start type — is reconciled on every install, so a reinstall with
  another `BinDir` cannot leave the SCM launching an old executable.
- **The installer is idempotent.** When the node already has an identity
  (`worker.json`), the enrollment is not redone: the script only repairs the
  service, so no second worker is created and no token is consumed.
- **The state directory is locked down before anything secret lands in it.**
  The ACL is applied on every run (not only when the directory is created),
  a failure is fatal instead of a warning, the effective ACL is read back and
  the install stops if `Users`, `Authenticated Users` or `Everyone` can still
  read it.
- **The worker's CA file is no longer optional.** A configured hub CA that
  cannot be read, or that is not a PEM certificate, now fails with the path
  and the reason, instead of being silently skipped and surfacing later as a
  misleading "invalid peer certificate: UnknownIssuer".
- **The enrollment message follows the real state** returned by the hub: an
  auto-approved node comes back ACTIVE and is no longer announced as PENDING.
- **Windows ARM64 is refused before any download**: only windows/amd64 is
  published, and the installer now says so exactly instead of asking for an
  asset that does not exist.

### Fixed
- **The stack could stay up but serve nothing.** A stop request to the host
  (SIGTERM) asks PostgreSQL for a *smart* shutdown, which waits for every open
  client session: the hub's pool kept its sessions forever, so the database
  stayed in "shutting down" — the container was running, the hub could not
  reach it, and the whole stack (API, MCP, dashboard) answered errors. Two
  fixes: the hub's pool closes idle sessions (`idle_timeout`) and recycles
  its connections, and the watchdog now recycles a container that is running
  but *unhealthy* — it only used to restart the ones that were stopped.

### Fixed
- **The Windows worker could not be installed or updated.** The manifest
  published at `/dist/checksums.txt` listed only the Linux assets, so the
  Windows installer downloaded the binary correctly and then failed with "no
  checksum entry". The build script now writes one manifest line per
  published asset, and the release pipeline builds and publishes the Windows
  binary (mingw-w64, the same target as the local build) next to the two
  Linux ones.
- **The worker no longer compiles for Windows**: the heartbeat now reports
  the installed Obscura engine version, and that module only exists on Linux.
  The report is `None` elsewhere, and the Windows-only code path is clean
  again under `-D warnings`.
- **The Windows installer** runs the CA fetch with `-SkipCertificateCheck`
  under PowerShell 7 (the `ServicePointManager` callback does not affect the
  PowerShell 6+ web cmdlets) and keeps that callback for Windows PowerShell
  5.1. It no longer calls `exit`, so a failure cannot close an interactive
  session. The download goes to a `.part` file, is verified in full, and only
  then replaces the binary (with a rollback if the replacement fails). The
  checksum parser accepts CRLF and LF, tolerates the usual spacing, and
  matches the asset name exactly. The hub's published assets are listed when
  the manifest has no entry for the expected one.

### Changed
- **The audit log is append-only in the database too.** Triggers refuse
  `UPDATE`, `DELETE` and `TRUNCATE` on `audit_log` (migration 0018). An action
  and its audit entry are now written in one transaction, so a crash between
  the two no longer leaves an action without a trace.
- **A pending task expires after 24 hours.** A command queued for a VM that is
  off no longer runs weeks later when the VM comes back. The hub cancels it
  with the reason and a `task_cancelled` audit entry. Set
  `HUGINN_PENDING_TASK_MAX_AGE_HOURS` to change the delay, or to `0` to turn
  it off. On upgrade, pending tasks older than that are cancelled.
- **The hub stops cleanly.** On shutdown, open live streams close and worker
  long-polls answer at once, and the hub exits within 8 seconds, before the
  container engine kills it.
- **The MCP server lists only the tools your role can use.** A viewer token
  no longer sees tools that the hub would refuse. The hub still checks every
  call.
- **The dashboard shows a worker's local execution limit.** Each worker
  reports its `max_exec_mode` in its heartbeat (migration 0019). The VM page
  shows the requested mode, the local limit and the effective mode. A worker
  that does not report it shows "not reported". The value is only shown and
  never used to allow a task.
- **The audit page lists every event type and keeps the chain state on
  screen.** The result of "Verify chain" stays in a panel with the row count,
  the last id and, when the chain is broken, the reason and the row.
- **The documentation was refreshed** against the code it describes, and now
  passes an automated writing check. The pages cover what actually shipped in
  this cycle: the browser automation subsystem (engine state, step reference,
  validation), the MCP tools that now return the result instead of a handle,
  the revocable sessions, the crypto stack, the browser security model, the
  supply-chain and CI gates, and the release rollout. A new `ci-docs` workflow
  runs the SlopMonster checker over the shipped copy on every pull request, so
  a draft that reads like machine output fails the build instead of shipping.
- **The documentation now matches the documented code for the remaining
  controls.** It describes the local worker ceiling in `worker.json` and the
  first mode adopted by older workers, task cancellation at claim and the
  sweeper behaviour, per-user MCP tokens capped at operator with expiry, rate
  profiles and trusted-proxy limits, the browser engine systemd sandbox and
  network policy, signed worker updates, the
  versioned audit chain and exported anchors, admin-approved Obscura releases,
  and installers that pin the script and CA fingerprints without changing the
  system trust store.

## [1.10.1] — 2026-10.25

### Fixed
- **The fleet list showed the wrong IP**: the hub stored the address it saw
  at enrollment — the NAT/bridge address of the node's network, which
  podman allocates *identically* on different hosts (two nodes showed the
  same `10.89.0.1`). The worker now reports the address the kernel
  actually picks to reach the hub (its route's source address), at
  enrollment and at every heartbeat.

## [1.10.0] — 2026-10-25

### Added
- **The Obscura engine state of a node is now visible** (the engine lives on
  the *worker's* filesystem, so only the worker can answer): the worker
  reports the installed engine version in its heartbeat, the hub stores it
  (`vms.browser_engine_version`, migration 0009) and exposes it on the VM
  payload, and the dashboard's browser card shows a **status dot** — green
  with the version when the engine is installed, **red** when it is missing
  (with the run button disabled and the reason spelled out), grey while the
  worker has not reported yet (a worker that predates the report never
  reports, so its state stays "unknown" and the run is not blocked). The
  install button becomes "Reinstall browser engine" once the engine is
  there. A worker that reports no engine says so explicitly — the field's
  absence (an older worker) is never read as "not installed".

## [1.9.0] — 2026-10-25

### Security
- **The container base images are pinned by digest** (`rust:1-slim`,
  `debian:stable-slim`, `postgres:16-alpine`, `caddy:2-alpine`): a tag can be
  re-pointed silently, a digest cannot. Dependabot keeps the digests current
  (the `docker` ecosystem is now configured for `hub-rs/`, `mcp-rs/` and
  `deploy/`).
- **`main` is protected by a repository ruleset**: a pull request is required
  (admins included), the 15 CI checks are *required status checks* (a merge is
  blocked while one is red), no force-push, no branch deletion, linear
  history. The rules are documented in CONTRIBUTING.md.
- **The workflows are linted** (`actionlint`) on every pull request: a syntax
  error, a wrong `permissions:` block or an unresolvable action reference is
  caught before it can silently disable a gate.
- **RUSTSEC-2026-0387 (crypto-bigint) — remediated, not ignored**: a new
  advisory (published 2026-10-23) flags timing variability in operations that
  were meant to be constant-time in `crypto-bigint` < 0.7.6, which reached the
  hub through `elliptic-curve 0.13` → `p256`/`p384` 0.13. The fix requires the
  elliptic-curve stack to move to 0.14, which in turn requires `jsonwebtoken`
  to stop pinning `p256` 0.13 — it now runs on the `aws_lc_rs` backend
  (same verification semantics for RS256/ES256, no vulnerable crate in the
  tree), and the hub's own `p256` dependency moves to 0.14 for the WebAuthn
  ES256 path. `cargo audit` now reports **0 vulnerabilities** for all three
  crates, with no new ignore. The build needs `cmake` + `make` for
  `aws-lc-sys` (build stage only; the runtime image is unchanged).
  The `RUSTSEC-2023-0071` (`rsa`) ignore is also restated with an accurate
  rationale: `rsa` *is* compiled into the hub (WebAuthn RS256 attestation
  verification), but the Marvin attack targets PKCS#1 v1.5 *decryption*, which
  the hub never performs, and the verification path it does use is
  constant-time (`subtle::ConstantTimeEq` accumulation, no early exit).
  
### Changed
- **The MCP tools that create a task now return the RESULT, not a handle**:
  `browser_start`, `browser_navigate`, `browser_screenshot`, `browser_pdf`,
  `browser_eval`, `browser_install`, `execute_action` and `execute_command`
  wait for their task and hand back the finished task (stdout/stderr inline)
  — the agent no longer has to guess that it must call `wait_for_task`
  afterwards. The wait uses the hub's `GET /api/tasks/{id}/wait` endpoint
  (the hub holds it server-side), bounded by the task's own timeout and by a
  90 s ceiling that keeps the response under the 100 s limit a CDN in front
  of the MCP imposes. `wait=false` restores the previous behaviour (the task
  handle straight away) for the long ones. The MCP no longer asks the hub
  for its own 30 s create-side wait — that window collided with the MCP's
  own request timeout.
  
### Fixed
- **The hub now validates the browser steps it queues** (it was the only front
  door that did not): a step naming an action the worker cannot execute
  (`"naviguer"`), or missing its own required field (`click` without a
  selector, `type` without a text, `eval` without JavaScript, a `scroll`
  without `selector`/`to`, a `set_viewport` outside 200-5000 px, a cookie
  whose URL is not http(s)), is refused with **400** instead of being queued
  and failing on the worker. The hub's validator is now the canonical gate and
  mirrors the worker's bounds **exactly** (selector 512, `type` text 10 KiB,
  `eval` script 64 KiB, `wait_for_text` 512, 20 cookies, URL 2048) — the MCP
  keeps its own copy as defence in depth.
- **The worker routes authenticate before parsing the payload**:
  `POST /api/worker/heartbeat` and `POST /api/worker/tasks/{id}/result`
  answered **400** about the caller's own body before checking the
  credentials, which let an anonymous caller tell that the endpoint was
  alive (and what was wrong with its body). They now answer **401** whatever
  they send.
- **The worker is now compiled for Windows** in CI (weekly job): the Windows
  path (`install.ps1`, `#[cfg(windows)]` code) had never been built by any
  pipeline, so a Windows-only break could only surface on a user's machine.
  The job compiles the worker and its test binaries on a Windows runner; it is
  not a merge gate yet — the Windows test code is not known to compile — it
  exists to make the rot visible instead of silent.
- **Server-side session revocation** (audit finding F-08): a per-user
  `session_epoch` counter now travels in the access token and is compared
  with the stored value on every request. A logout, a password change or an
  MFA reset therefore kills the sessions opened with the old credentials —
  immediately, with no denylist to store or purge. Tokens issued before the
  migration carry no epoch and count as epoch 0 (they stay valid until they
  expire, exactly as before). The access-token payload gains one claim
  (`epoch`); the endpoint parity gate is unaffected (JWTs are normalized),
  and the frozen Python byte-vector test now pins the encoder rather than
  the whole claim set.
- **Full security audit** (OWASP WSTG + ASVS, four parallel deep-dive reviews
  plus an infrastructure and supply-chain pass). 8 high-severity findings and
  ~30 medium/low ones were fixed, each with a regression test. See
  [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the complete report.
  - Hub: a JWT without `exp` was accepted (permanent credential) — `exp` is
    now mandatory; the login throttle was per-IP only (distributed brute-force
    against one account was unthrottled) — a second per-account window was
    added; the LDAP fallback was allowed over cleartext `ldap://` — an
    encrypted transport is now required; the OIDC id_token nonce check was
    skipped when the cookie was missing — it is now mandatory; the
    `webauthn_challenges` table was never purged — expired rows are now
    purged; the MCP service token was compared fail-open on an empty value —
    both sides now refuse an empty token; the Obscura engine download now
    goes through an outbound policy (HTTPS only, GitHub host allowlist, every
    redirect hop re-validated, byte caps); the enrollment token is the
    authority for the browser-engine install; `password_hash` /
    `totp_secret_enc` are never serialized by the row model; the prod
    fail-closed secret gate now detects placeholders case-insensitively and
    also checks the database password.
  - Worker: the root worker resolved `systemctl`/`apt-get`/`sh` through the
    inherited PATH (local code execution as root) — every child now runs with
    a pinned PATH; the Obscura tarball extraction was unbounded and followed
    symlinks — it is now a bounded, `O_NOFOLLOW`, 0700→0755 write; the
    process-group kill could race with the child's reaping; a hanging
    health-check left a root child alive; the downloaded update could be a
    script (ELF magic is now required); the CDP port could be pre-bound by a
    local attacker (ownership is now verified through /proc); `worker.json`
    could be written through a symlink; the task id was interpolated raw into
    the result URL; the systemd unit accepted control characters in a path.
  - MCP: the service token was never validated locally (an empty token was
    relayed and accepted by a hub configured with one — an unauthenticated
    fleet-control proxy); the client IP came from the first
    `X-Forwarded-For` hop (client-controlled, so IP-pinned tokens were
    forgeable) — the last-hop rule and a trusted-proxy list now apply;
    authentication failures were not rate-limited; the resolved VM id was not
    filtered before being interpolated into a URL.
  - Dashboard: the access token was persisted in `localStorage` — it now
    lives in `sessionStorage`; routes were not role-guarded — they now mirror
    the hub's policy; `react-router-dom` 6.30.4 → 6.30.6 (open redirect
    leading to XSS); the CSP gained `form-action` and `frame-src`.
  - CI/CD: every action is pinned to a commit SHA, the workflows declare
    `permissions: contents: read`, checkouts no longer persist the job
    token, installs use `npm ci`, and a new `security` workflow runs
    gitleaks, cargo/npm audits and Trivy image/IaC scans. `.dockerignore`
    files stop `COPY . .` from baking `node_modules` and local `.env` files
    into an image layer.

### Added
- **`browser_enable` MCP tool** (17 tools): the browser capability gate was
  only reachable from the dashboard, so an agent could not arm a VM for
  browser automation. The new tool calls the existing admin hub route
  (`PUT /api/vms/{id}/browser-enabled`, audited `toggle_browser`) through the
  hub client, with the on-behalf-of identity carried like every other fleet
  call. Covered by a wiremock test asserting the PUT route, the body and the
  400s on a missing `vm_id` / `enabled`.
- **Full Obscura step vocabulary** (v1.7.0): `press_key` (Enter/Tab/arrows or
  one ASCII char — forms submit for real), `hover` (trusted mouse move),
  `scroll` (into view / top / bottom), `wait_for_text`, `title`,
  `set_viewport` (200-5000 px), `full_page` screenshots
  (`captureBeyondViewport`), `pdf` (Obscura's `Page.printToPDF` — base64
  `data:application/pdf` in stdout), `get_cookies`, and `set_cookies` (fills
  Obscura's request cookie jar; the page's `document.cookie` is a separate
  DOM store). MCP gains the `browser_pdf` shortcut (15 tools) and the
  dashboard a PDF preset + PDF download links in task results. Every step
  is verified against the real Obscura v0.2.4 binary by the E2E test, which
  now drives all 17 actions plus the failure paths (missing selector,
  wait timeouts, global timeout, unknown release). Step output is one line
  per step (multi-line details escaped) so captures stay parseable, and
  captures now ride the 1 MiB stdout budget instead of the per-step text
  cap (fixes latent truncation of large screenshots/PDFs).
- **Browser automation on Linux workers (Obscura)**: drive a headless browser
  on any Linux VM from the dashboard or through MCP tools (`browser_install`,
  `browser_start`, `browser_navigate`, `browser_screenshot`, `browser_eval`).
  Steps: navigate, click, type, eval, wait_for, get_text, get_html, screenshot.
  The engine is Obscura (Apache-2.0, third-party notice added) downloaded
  on-demand — never embedded in the worker binary. Linux only; Windows
  responds "not supported". See docs/browser.md.
- **`browser_install` task type** (admin-triggered): the worker downloads the
  hub-pinned engine release (fleet settings `browser_engine_version` +
  per-arch `browser_engine_sha256_*`, defaults: Obscura v0.2.4), verifies the
  SHA-256, checks glibc ≥ 2.35 (clear refusal on musl/Alpine), extracts
  strictly into `/opt/huginn/obscura/<version>/` with the Apache-2.0 license,
  smoke-tests `obscura --version`, and removes the engine on uninstall.
- **Per-VM browser capability gate** (`browser_enabled`, off by default):
  browser tasks are refused until an admin enables the VM
  (`PUT /api/vms/{id}/browser-enabled`, audited `toggle_browser`) — the
  browser equivalent of the exec-mode gate. Engine install is admin-only and
  audited (`browser_install_task`).
- **Resource caps on the engine process**: `obscura serve` runs with
  `--workers 2 --max-connections 4` and `--worker-max-rss <MB>` whenever the
  installed release supports the flag (probed from its `serve --help`; the
  pinned v0.2.4 predates it). Default cap 512 MB, env-overridable
  (`HUGINN_BROWSER_MAX_RSS_MB`).

### Fixed
- **`PUT /api/settings` returned 500 on every save** (regression from the
  enrollment migration): the settings upsert had a bind for
  `enrollment_base_url` but no INSERT column for it. The column is now part
  of the INSERT (and the new engine columns with it), covered by a live
  round-trip regression test on both the INSERT and ON CONFLICT paths.
- **`enrollment_base_url` was not writable through `PUT /api/settings`** —
  the update schema never had the field; the dashboard value could only be
  changed via psql. The field is now part of the settings update (validated:
  empty or absolute http(s)://).
- **The parity gate was failing on `settings_get`** (28/29) since the
  enrollment migration: the post-parity settings keys are now filtered by the
  harness normalizer like the backup keys, and the gate is green again
  (29/29, re-verified end to end).

### Removed
- **The superseded Python/Go implementations — `hub/`, `mcp/`, `worker/` — are
  removed**; they are fully replaced by `hub-rs/`, `mcp-rs/`, and `worker-rs/`,
  which are in production and parity-gated (29/29 golden responses identical).
  The parity goldens and the security test vectors remain versioned in `hub-rs/`
  (`hub-rs/golden/`, `hub-rs/security_vectors.json`) for regression testing.
  Legacy CI (`.github/workflows/ci-hub.yml`, `ci-worker.yml`) is gone, and
  `release.yml` now builds only the Rust artifacts (worker binaries + checksums,
  `mcp-rs` and `hub-rs` images). Related auth work (WebAuthn/OIDC/LDAP ports to
  Rust) is landing separately on this branch.

## [1.4.0] — Rust worker + Rust MCP server, event-driven hub long-poll

### Added
- **`worker-rs/` — the fleet worker in Rust** (full behavioral port of the Go
  worker: identical CLI, wire protocol, and `worker.json` state file — the hub
  and `install.sh` see no difference). Static musl binaries (`linux/amd64`,
  `linux/arm64`): **3.2–3.6 MB vs 6.0 MB Go (−45 %)** and ~1–3 MB idle RAM vs
  10–20 MB (no GC runtime) — across a 100-VM fleet that is ~1.5 GB → ~200 MB
  aggregate. 46 tests ported from the Go suite (no-shell exec, output caps,
  whitelist injection rejection, retry policy, exec-mode gating,
  SSRF allowlist incl. every redirect hop, atomic update + rollback).
  The Go worker in `worker/` is kept during fleet validation; see
  `worker-rs/PARITY.md`.
- **`mcp-rs/` — the MCP server in Rust** (port of the Python/FastMCP server:
  same 9 tools, same per-user Bearer auth validated against
  `/api/mcp/whoami`, same on-behalf-of attribution and client-IP forwarding).
  Hand-rolled JSON-RPC 2.0 + MCP streamable-HTTP (stateless, json-response)
  and stdio transports — fully unit- and e2e-tested (10 tests). Single static
  binary instead of a ~250 MB Python image; ~3–5 MB RAM vs 41 MB. See
  `mcp-rs/PARITY.md`.
- `deploy/build-artifacts.sh` builds the Rust worker by default
  (cargo-zigbuild musl cross-compilation); `--go` keeps the legacy pipeline.
- Release CI (`.github/workflows/release.yml`): Rust worker cross-build +
  checksums (same asset names), MCP build/test/clippy + Docker smoke, hub test
  suite, and the legacy Go assets kept under `-go` suffixed checksums.

### Changed
- **Hub worker long-poll is now event-driven**: instead of re-checking the
  queue every 0.5 s per waiting worker (2N queries/s at N workers idle), a
  queued task now wakes only that VM's parked poll via a commit-scoped
  notifier — task pickup latency **≤0.5 s → <200 ms**, idle DB load **~0**.
  No API/schema change (same `/api/worker/tasks/next?wait=N`).
- The MCP service in `deploy/docker-compose*.yml` now builds from `mcp-rs/`.
  The Python server in `mcp/` remains as reference during the transition.


### Added
- **Custom commands (admin-defined)**: admins can define commands in the
  dashboard (Commands page) that VMs run **without a shell** — **one full command
  per line**; the commands run in order and **stop at the first failure**. Lines
  are tokenized respecting quotes (`echo "a b"` → two tokens) but never executed
  through a shell. A new third exec mode, `custom`, sits between `whitelist`
  (built-ins only) and `unrestricted` (free shell). A custom command runs on a VM
  only if it's **double-gated**: the VM is in `custom`/`unrestricted` mode AND
  carries one of the command's tags. The fixed-argv commands ship to the worker
  in the task payload; the worker independently refuses them outside custom mode.
  Admin-only CRUD, fully audited. Requires worker ≥ v1.3.0. Custom commands run
  via MCP `execute_action` by name like built-ins; the new `list_actions(vm_id?)`
  MCP tool discovers them (optionally only those runnable on a given VM).
- **MCP tools accept a VM name or id**: `get_vm_status`, `execute_action`,
  `execute_command`, and `trigger_update` now resolve a VM **name** as well as an
  id, case-insensitively (exact match preferred, then active record; ambiguous
  names error). Names are stable across
  re-enrollment — which mints a new id, so a cached id starts returning 404 — so
  agents should prefer the name.
- **Live dashboard (SSE)**: a `GET /api/events` Server-Sent Events stream pushes
  tiny hints (`{"type":"tasks"}` / `"vms"`) to connected dashboards, which
  invalidate the matching query cache — so worker results and background state
  changes (offline detection, swept tasks) appear instantly instead of waiting
  for the next poll. The dashboard reads it via fetch streaming so the JWT stays
  in the Authorization header (never in a URL/log); reconnects with backoff. The
  DB connection is released before streaming; periodic polling stays as a
  fallback. Built on the same in-process notifier as the task wait endpoint.
- **Event-driven task completion**: a new `GET /api/tasks/{id}/wait` long-poll
  blocks until a task is terminal (or a timeout), woken the instant the worker
  submits its result instead of polling. `wait=true` on actions/commands now uses
  the same mechanism (no more internal 0.25s poll loop). New MCP tool
  `wait_for_task(task_id, timeout?)` so agents stop poll-looping `get_task` after
  launching a long task with `wait=false`.
- **Compact roster**: MCP `list_vms(brief=true)` returns just id, name, state,
  mode per VM — a low-token session-opening overview.
- **Worker retry**: idempotent read-only actions (status, metrics,
  list_upgradable_packages) retry with exponential backoff on transient failure;
  mutating actions and free commands still run exactly once.
- **Telemetry on approval**: approving a pending VM auto-queues a status+metrics
  refresh so the dashboard shows live data on the pending→active transition.
- **Per-user MCP tokens**: each user creates, names, and revokes their own MCP
  tokens in the dashboard (MCP Tokens page). Actions taken through MCP now run
  with the user's **real role** and are attributed to them in the audit log as
  `mcp · <username>`, with the originating client IP.
- **Per-token IP allow-list**: an MCP token can be pinned to a single IP or CIDR
  (editable later). Requests from any other source are rejected. The check uses
  the real client IP stamped by Caddy as `X-Real-IP` (overwriting client-supplied
  values), so it cannot be bypassed by forging a header.

### Changed
- The single shared MCP **client token** (`HUGINN_MCP_MCP_CLIENT_TOKEN`,
  hub-generated and dashboard-rotatable) is **replaced** by the per-user tokens
  above. The MCP server no longer takes a client-token env var; the HTTP endpoint
  is gated by per-user tokens validated against the hub. `HUGINN_MCP_SERVICE_TOKEN`
  (MCP↔hub trust) is unchanged. Existing agents must switch to a per-user token.
- The MCP streamable-http server now runs stateless, so each request is
  attributed to the user that made it (not the user that opened the session).

### Removed
- `GET/PUT /api/settings/mcp-token` and the `settings.mcp_client_token` column.

## [1.0.0] - 2026-06-18

### Added
- **Two-factor authentication**: TOTP authenticator support (with single-use
  backup codes) and **WebAuthn passkeys** for phishing-resistant passwordless
  login. Self-service enrollment on a new Account/Security page; admins can
  reset a locked-out user's factors. TOTP secrets encrypted at rest.
- **SSO-first login**: when OIDC is enabled the password form is disabled by
  default, re-enabled via `HUGINN_ALLOW_PASSWORD_LOGIN`; admin 2FA can be
  enforced (`HUGINN_REQUIRE_ADMIN_MFA`). See `docs/auth.md`.
- **LDAP / LDAPS** authentication backend (admin-configurable).
- **Tags / groups**: admin-created colored tags, fleet filtering, bulk actions
  by tag, and per-VM assignment.
- **Scheduled commands**: cron/preset-driven actions or commands targeting a VM,
  a tag, or the whole active fleet.
- **Home dashboard**: fleet-health overview, recent activity, upcoming
  schedules, and stale-worker updates.
- **Permanent deletion** of revoked VMs (audit history preserved).
- **Offline notifications** (Discord + generic webhook) for VM offline/recovered
  and task-failure events.
- MCP client token is generated by the hub and rotatable from the dashboard;
  agent setup snippets are shown ready-to-paste.
- The dashboard now calls the API **same-origin** (no baked hub URL), so it works
  behind any reverse proxy / SSO forward-auth without CORS.
- Core iteration: hub (FastAPI + PostgreSQL), Go worker, MCP façade.
- Two production deployment options you can choose between: **Docker Compose +
  Caddy** (single host, automatic HTTPS) and **Kubernetes** manifests. Plus the
  local dev compose.
- React dashboard (Vite + TypeScript): local + OIDC login, fleet roster,
  per-node actions/updates/unrestricted shell, enrollment tokens, audit log with
  chain verification, and settings. Configurable CORS on the hub; OIDC can hand
  the token back to the SPA via fragment redirect.
- Worker enrollment with one-line installer, manual approval, and per-worker
  secrets.
- Whitelisted action execution and opt-in, audited unrestricted command mode.
- Sync and async (task-queue) execution with polling and dead-lettering.
- Atomic, rollback-safe worker self-update gated by an SSRF allowlist.
- Append-only, hash-chained audit log.
- Local (Argon2id) and OIDC (Authentik) authentication with read-only/operator/
  admin capability tiers.

### Security
- The post-password MFA "challenge token" is scope-restricted and rejected by
  every business endpoint; TOTP verification is replay-guarded and rate-limited.
- Passkey login requires user verification and a registrable-domain RP id (bare
  IPs rejected); challenges are single-use and signature counters checked for
  cloned authenticators.
- The OIDC flow fetches JWKS over httpx, verifies a nonce, and rate-limits its
  endpoints; the hub also fails closed on a weak `HUGINN_MFA_ENCRYPTION_KEY`.
- The MCP agent is an operator, not an admin: a leaked service token cannot
  approve VMs, toggle unrestricted mode, manage tokens, or change settings.
- Free-command execution requires operator privileges and is refused locally by
  the worker unless it has observed unrestricted mode (defense in depth).
- The hub fails closed in production when started with placeholder/weak secrets.
- Release-update SSRF allowlist rejects IP literals and internal hostnames; repo
  and version are pattern-validated.
- Audit-log appends are serialized to keep the hash chain consistent under
  concurrency.

[1.0.0]: releases/tag/v1.0.0
