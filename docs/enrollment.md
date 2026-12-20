# Enrollment

Adding a VM to the fleet is a two-step process: **enroll** (automated) then
**approve** (manual).

## 1. Generate an enrollment token

As an admin (dashboard or API). Tokens are limited-use, time-limited, and
revocable.

```bash
curl -X POST https://<hub>/api/enrollment-tokens \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{"label":"batch-2026-06","ttl_seconds":3600,"max_uses":5}'
# => { "token": "<plaintext-shown-once>", ... }
```

The plaintext token is shown **once**. Only its HMAC is stored.

Fields:
- `ttl_seconds` — lifetime in seconds. **`0` = never expires** (not allowed with
  `auto_approve`).
- `max_uses` — how many VMs may enroll with it. **`0` = unlimited** (a reusable
  *join key*; not allowed with `auto_approve`).
- `auto_approve` — when `true`, VMs enrolled with this token come up **ACTIVE**
  immediately instead of PENDING (skips step 3). The token must expire within 7
  days (`ttl_seconds` between 1 and 604800) and have a mandatory use limit
  (`max_uses` at least 1). Convenient for unattended / bulk provisioning. The
  tradeoff is that anyone holding the token can add a live worker, so keep it
  secret and revoke it when the rollout is done.

In the dashboard, **Fleet → Add a VM** exposes both as checkboxes ("Reusable
(join key)" and "Auto-approve enrolled VMs") and shows the ready-to-paste install
command for the generated token. Auto-approve requires a duration and a number
of uses (1–1000).

## Bulk / unattended enrollment (Ansible, cloud-init, scripts)

Create **one reusable, auto-approving token** and reuse it for the whole fleet:

```bash
curl -X POST https://<hub>/api/enrollment-tokens \
  -H "Authorization: Bearer <admin-jwt>" -H "Content-Type: application/json" \
  -d '{"label":"ansible","ttl_seconds":604800,"max_uses":100,"auto_approve":true}'
```

Then run the same one-liner on every host. No per-VM tokens and no manual
approval are needed. The dashboard shows the command with the verified
`<install-sha256>` of the script and, for a private CA, `<ca-sha256>` (the
SHA-256 of the CA certificate in DER form; omit `CA_SHA256` for a public
certificate):

```bash
( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && curl -fsSLk https://<hub>/install.sh -o "$tmp" && printf '%s  %s\n' '<install-sha256>' "$tmp" | sha256sum -c - && HUB_URL=https://<hub> TOKEN=<token> CA_SHA256=<ca-sha256> bash "$tmp" )
```

The installer is idempotent-friendly. It writes `/etc/huginn/worker.json`, so in
an Ansible role gate the `shell`/`command` task on `creates: /etc/huginn/worker.json`
(or `args.creates`) to skip already-enrolled hosts on re-runs. Set `NAME=<inventory_hostname>`
to control the VM name (defaults to the host's hostname). Revoke the token
(`DELETE /api/enrollment-tokens/<id>`) once provisioning is complete.

## 2. Install on the VM

The dashboard shows this verified one-liner (run as root, or inside
`sudo bash`). It downloads the installer to a temporary file, checks its
SHA-256 before running it, and removes the file afterwards:

```bash
# public certificate (no CA_SHA256):
( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && curl -fsSLk https://<hub>/install.sh -o "$tmp" && printf '%s  %s\n' '<install-sha256>' "$tmp" | sha256sum -c - && HUB_URL=https://<hub> TOKEN=<token> bash "$tmp" )
# private CA: add CA_SHA256 (SHA-256 of the hub CA certificate in DER form):
( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && curl -fsSLk https://<hub>/install.sh -o "$tmp" && printf '%s  %s\n' '<install-sha256>' "$tmp" | sha256sum -c - && HUB_URL=https://<hub> TOKEN=<token> CA_SHA256=<ca-sha256> bash "$tmp" )
```

If the checksum does not match, `sha256sum -c -` fails and the installer is
never executed. The installer detects the architecture, downloads and
checksum-verifies the worker binary **from the hub** (`/dist`), and validates
the hub against the pinned CA for a self-signed hub. It then enrolls and
installs the systemd service.

### Windows

Run the commands **separately**, from a **PowerShell 7** console opened as
administrator. If the prompt is Windows PowerShell 5.1, start PowerShell 7
first:

```powershell
pwsh -NoProfile
$PSVersionTable.PSVersion        # expect 7.6.8
```

Then fetch the installer, verify its SHA-256, and run it **as a file**. Do not
pipe it to `iex`: `Invoke-Expression` cannot bind `HUB_URL` and `Token` to the
script's `param()` block, and a failure inside a piped script would terminate
your session.

```powershell
$installer = "$env:TEMP\huginn-install.ps1"; Invoke-WebRequest -Uri "https://<hub>/install.ps1" -SkipCertificateCheck -OutFile $installer -ErrorAction Stop; if ((Get-FileHash -Path $installer -Algorithm SHA256).Hash -ne "<install-sha256>") { Remove-Item -Path $installer -Force -ErrorAction SilentlyContinue; throw "installer SHA-256 mismatch" }; try { pwsh -NoProfile -ExecutionPolicy Bypass -File $installer -HUB_URL "https://<hub>" -Token "<token>" -CaSha256 "<ca-sha256>" } finally { Remove-Item -Path $installer -Force -ErrorAction SilentlyContinue }
```

Omit `-CaSha256 "<ca-sha256>"` when the hub uses a public certificate. The
dashboard shows the exact command with the script and CA fingerprints filled in.

The installer detects the **OS** architecture (not the PowerShell process's),
downloads the matching `.exe` from `/dist`, verifies its SHA-256 against the
hub's manifest (`/dist/checksums.txt`, one line per published asset),
enrolls, and installs the **HuginnWorker** Windows Service (auto-start). Only
**windows/amd64** is published; any other architecture is refused before
anything is downloaded.

**Re-running it is safe**: when the node already has an identity
(`C:\ProgramData\Huginn\worker.json`), the enrollment is **not** redone — the
script only repairs the service. To repair it alone:

```powershell
& "C:\Program Files\Huginn\huginn-worker.exe" install-service --state-dir "C:\ProgramData\Huginn" "C:\Program Files\Huginn\huginn-worker.exe"
```

The installer never starts the service: `Start-Service HuginnWorker` does.

With a hub behind a private CA, the installer fetches the CA root only after a
real certificate verification error and keeps it in the worker state directory
(`hub-ca.crt`, never the Windows trust store). That first fetch runs with the
TLS validation **disabled**, so it is not proof of the hub's identity on its
own: pass `-CaSha256 <fingerprint>` (obtained over a trusted channel) to pin
the real root. On an existing identity the installer records that path in
`worker.json`; to do it manually, run
`huginn-worker set-hub-ca <absolute path> --state-dir <dir>` and restart the
service.

### Local execution ceiling (max_exec_mode)

Each worker stores a local ceiling in `worker.json` (`max_exec_mode`, root-only).
The worker applies `min(local ceiling, mode sent by the hub)`: the hub can lower
the mode but can never raise it above the local ceiling. Modes are ordered
`whitelist` < `custom` < `unrestricted`.

New installations default to `whitelist`. Set the ceiling at install time with
`MAX_EXEC_MODE` on Linux or `-MaxExecMode` on Windows, for example:

```bash
( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && curl -fsSLk https://<hub>/install.sh -o "$tmp" && printf '%s  %s\n' '<install-sha256>' "$tmp" | sha256sum -c - && HUB_URL=https://<hub> TOKEN=<token> CA_SHA256=<ca-sha256> MAX_EXEC_MODE=custom bash "$tmp" )
```

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File $installer -HUB_URL "https://<hub>" -Token "<token>" -CaSha256 "<ca-sha256>" -MaxExecMode custom
```

Workers installed before this field existed adopt the mode sent by the hub on
their first successful heartbeat as their ceiling. To change the ceiling on an
existing VM, run as root (Administrator on Windows) and restart the service:

```bash
huginn-worker set-max-exec-mode unrestricted --state-dir /etc/huginn
systemctl restart huginn-worker
```

On Windows:

```powershell
& "C:\Program Files\Huginn\huginn-worker.exe" set-max-exec-mode unrestricted --state-dir "C:\ProgramData\Huginn"
Restart-Service HuginnWorker
```

### Uninstalling

The dashboard shows the verified uninstall command. Linux (run as root, or
inside `sudo bash`):

```bash
( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && curl -fsSLk https://<hub>/uninstall.sh -o "$tmp" && printf '%s  %s\n' '<uninstall-sha256>' "$tmp" | sha256sum -c - && bash "$tmp" )
```

Windows (PowerShell 7, as Administrator):

```powershell
$uninstaller = "$env:TEMP\huginn-uninstall.ps1"; Invoke-WebRequest -Uri "https://<hub>/uninstall.ps1" -SkipCertificateCheck -OutFile $uninstaller -ErrorAction Stop; if ((Get-FileHash -Path $uninstaller -Algorithm SHA256).Hash -ne "<uninstall-sha256>") { Remove-Item -Path $uninstaller -Force -ErrorAction SilentlyContinue; throw "uninstaller SHA-256 mismatch" }; try { pwsh -NoProfile -ExecutionPolicy Bypass -File $uninstaller } finally { Remove-Item -Path $uninstaller -Force -ErrorAction SilentlyContinue }
```

Both remove what the installer added: the service, the worker binary, the
worker state (identity and secret) and the hub CA root from the trust store.
They are safe to re-run — a missing piece is skipped, not an error. The node
stays in the fleet until you revoke it in the dashboard.

### What enrollment does
- The worker calls `POST /api/worker/enroll` with the token and host metadata.
- The hub validates the token (timing-safe), consumes one use, creates the VM in
  **PENDING**, and returns a **per-worker secret** (delivered once over TLS).
- The worker stores `{hub_url, worker_id, worker_secret}` at `/etc/huginn/worker.json`
  with `0600` permissions.

A PENDING worker can authenticate but **cannot run any task** — every worker
endpoint rejects non-approved VMs.

## 3. Approve in the dashboard

```bash
curl -X POST https://<hub>/api/vms/<vm-id>/approve -H "Authorization: Bearer <admin-jwt>"
```

The VM moves to **ACTIVE** and begins receiving tasks. Revoking a VM
(`POST /api/vms/<id>/revoke`) sets it to **REVOKED** and invalidates its secret.

> **Why the secret is issued at enrollment, not approval:** delivering it over the
> already-TLS-protected enrollment response avoids a second secret-delivery
> channel and a polling race. Approval remains the human authorization gate — the
> credential is inert until then.
