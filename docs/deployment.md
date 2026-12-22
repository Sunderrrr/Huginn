# Deployment

Pick the path that fits your scale:

| Mode | Best for | What you get |
|---|---|---|
| **Local** (compose) | development | the full stack on `localhost`, ports exposed |
| **Docker production** (compose + Caddy) | a single host | hardened stack behind Caddy with **automatic HTTPS** |
| **Kubernetes** | managed clusters | example manifests for each service, the ingress and a network policy |

Docker and Kubernetes are first-class alternatives — you do **not** need
Kubernetes to run Huginn in production.

> **dev vs prod is just which compose file you run.** A plain `docker compose up`
> uses the default `docker-compose.yml` (dev — direct ports, no Caddy).
> Production requires `-f docker-compose.prod.yml --env-file .env.prod`. Each
> reads its own env file in `deploy/`: dev → `.env`, prod → `.env.prod`.

## Local (docker-compose)

```bash
cp deploy/.env.example deploy/.env   # then edit secrets
cd deploy && docker compose up --build
```

Brings up PostgreSQL, the hub (`:8000`), the dashboard (`:5173`), and the MCP
server (`:9000`). The hub applies its embedded schema migrations on startup
(idempotent) and bootstraps the first admin from `HUGINN_BOOTSTRAP_ADMIN_*`.

## Docker production (single host)

Caddy terminates TLS and routes everything under one domain, so the dashboard
and API share an origin (no CORS): `/` → dashboard, `/api` + `/healthz` → hub,
`/mcp` → MCP. Only Caddy publishes ports (80/443).

```bash
cd deploy
cp .env.prod.example .env.prod        # set HUGINN_DOMAIN=example.com + real secrets
./build-artifacts.sh vX.Y.Z           # build the worker binaries the hub serves
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
```

`build-artifacts.sh` cross-compiles the worker into `deploy/artifacts/`, which
Caddy serves at `https://example.com/dist/`. This makes the install one-liner
**self-contained** — workers download the binary (and the hub's CA root) from the
hub itself, with no external release required. Re-run it whenever the worker
changes.

The container base images are pinned **by digest**, not by tag: a tag can be
re-pointed silently, a digest cannot. Dependabot keeps the digests current.

### Certificates

The bundled `Caddyfile` serves the certificate pair mounted from `deploy/certs/`
(`huginn.crt` and `huginn.key`), issued by your own CA. Its root is
`huginn-ca.crt`, served at `/caddy-root.crt` so a machine can bootstrap trust
before it enrolls.

The connection is encrypted either way, but a private CA means **browsers show
a one-time "not trusted" warning**: accept it, or import the CA root. The
Caddyfile sets `default_sni`, so access by bare IP (which sends no SNI) still
presents the right certificate.

For a public domain, replace the `tls` line in the Caddyfile with
`tls <your-email>`, remove the `auto_https disable_certs` line, and point
`HUGINN_DOMAIN` at the domain: Caddy then gets trusted Let's Encrypt
certificates.

### Reverse proxy

**Proxy chain.** Every hop in front of Caddy must be listed in
`HUGINN_EDGE_TRUSTED_PROXIES` (space-separated exact addresses or CIDRs). With
`trusted_proxies_strict`, Caddy then uses the rightmost untrusted address. List
each proxy's exact address, not the whole private or overlay range. Otherwise
every client reaches the hub with the proxy's IP, which makes the login limiter
global and the MCP IP pins useless. `/metrics` is served only to TCP peers in
`HUGINN_METRICS_ALLOWED_CIDRS` (loopback by default), whatever the `Host`
header.

### Notes

- `HUGINN_ENV` accepts `prod`, `production`, `dev`, `development`, or `test`
  (case and surrounding spaces are ignored). Any other value stops the hub at
  boot. The `prod` and `production` values enable the production checks below.
- In production the hub refuses to boot with placeholder or weak secrets,
  including a placeholder or weak `HUGINN_BOOTSTRAP_ADMIN_PASSWORD` (set it to
  at least 12 characters). It also refuses secrets reused across variables and
  secrets with fewer than 8 distinct characters. Generate each of these keys
  separately with `openssl rand -hex 32`:
  `HUGINN_JWT_SECRET`, `HUGINN_SECRET_HASH_KEY`, `HUGINN_MCP_SERVICE_TOKEN`,
  `HUGINN_MFA_ENCRYPTION_KEY`.
- `HUGINN_JWT_ALGORITHM` must be `HS256`. Any other value stops the hub at boot.
- `HUGINN_DB_MAX_OVERFLOW` is ignored. The hub uses a fixed database pool and
  logs a warning when this variable is set.
- The hub sees `X-Forwarded-Proto: https` from Caddy, satisfying
  `HUGINN_REQUIRE_TLS`. The forwarded header is only trusted when
  `HUGINN_TRUST_FORWARDED_FOR=true`, as declared in
  `deploy/docker-compose.prod.yml`.
- `HUGINN_MCP_TRUSTED_PROXY_CIDRS` must list the proxy that connects to the
  MCP server. An invalid entry stops the MCP server at boot.
- Workers enroll against `https://example.com`, and the dashboard is at the same URL.
- **MFA / passkeys**: set `HUGINN_WEBAUTHN_RP_ID` / `HUGINN_WEBAUTHN_ORIGIN`
  (they default to `HUGINN_DOMAIN`). Passkeys require a real domain. They do not
  work over a bare IP. TOTP works regardless. See [auth.md](auth.md).
- **Notifications**: Discord notifications escape VM-controlled fields as
  markdown and send with mentions disabled. A task notification fires once per
  real task transition, even if a worker replays its result.
- **Shutdown**: SIGTERM stops accepting connections, closes SSE streams and
  returns `null` from long-polls. The hub waits at most 8 seconds for remaining
  requests, then logs a message and exits.
- **Stale pending tasks**: `HUGINN_PENDING_TASK_MAX_AGE_HOURS` (24 by default,
  0 disables) cancels queued tasks that were waiting for an offline VM.

Upgrades: re-run the same `docker compose … up -d --build` (the hub re-applies
migrations on start).

## Task retention

Task output and finished task rows are deleted by an hourly background cleanup.
The defaults keep task output for 30 days, browser captures and browser steps
for 7 days, and finished task rows for 365 days. Set
`HUGINN_TASK_OUTPUT_RETENTION_DAYS`, `HUGINN_BROWSER_OUTPUT_RETENTION_DAYS` or
`HUGINN_TASK_RETENTION_DAYS` to `0` to keep that data forever. Values above
36,500 days (100 years) are capped at 36,500 days. Unfinished tasks and
audit rows are never deleted.

This deletes existing data after an upgrade. On the first start with this
version the hub logs how many output rows and task rows match the configured
windows. The first cleanup waits 24 hours after that start, then runs every hour
in batches of at most 500 rows and appends one audit entry with the counts only.
The task API and dashboard mark scrubbed tasks as output deleted.

## Backup encryption

Database backups are encrypted with [age](https://age-encryption.org) before
they are uploaded to S3. Create a key pair **on your own machine**, never on
the hub host, and keep the private key off the hub:

```bash
age-keygen -o huginn-backup.key
age-keygen -y huginn-backup.key   # prints the public key: age1…
```

In the dashboard's **Backups** page (or `PUT /api/settings`), paste the `age1…`
public key into **Age public key** and save. Nightly and manual backups are then
stored as `huginn-db-<timestamp>.sql.gz.age`. Until a key is configured,
backups are refused; the **Allow unencrypted backups** checkbox is an explicit,
off-by-default opt-in for storing plain `.sql.gz` dumps. Without a configured
key and without that opt-in, the backup job fails instead of uploading a
plaintext dump.

Restore on a trusted machine that holds the private key (`key.txt` is the
`age-keygen` output):

```bash
age -d -i key.txt huginn-db-<timestamp>.sql.gz.age | gunzip | psql "$DATABASE_URL"
```

### Keeping the stack up

Some hosts stop containers on their own (a supervisor, a maintenance script).
`restart: unless-stopped` does **not** bring back a container that was stopped
explicitly, so the hub and the TLS edge can stay down for hours.

`scripts/ensure-stack.sh` works with Docker and Podman and honors
`CONTAINER_ENGINE` like `deploy/manage.sh`. It is an idempotent check that
starts whatever is not running and recreates the project only if a container
vanished. The unit files live in `deploy/systemd/`
(`huginn-ensure-stack.service` and `huginn-ensure-stack.timer`); the service
sets `KillMode=process` so systemd does not kill `conmon` when the `oneshot`
exits. Copy them to `/etc/systemd/system/` and run:

```bash
systemctl daemon-reload
systemctl enable --now huginn-ensure-stack.timer   # every two minutes
```

See `deploy/README.md` for the details.

### Verify the deployment

After `up -d`, confirm the stack end-to-end (use `-k` only for the `localhost`
internal CA, dropped with a real domain):

```bash
# All five services up (postgres healthy, hub/mcp/dashboard/caddy running)
docker compose -f docker-compose.prod.yml --env-file .env.prod ps

curl -sk https://$HUGINN_DOMAIN/healthz                  # {"status":"ok"}
curl -sk -o /dev/null -w "%{http_code}\n" https://$HUGINN_DOMAIN/          # 200 (dashboard)
curl -sk -o /dev/null -w "%{http_code}\n" https://$HUGINN_DOMAIN/fleet     # 200 (SPA fallback)
curl -sk -o /dev/null -w "%{http_code}\n" https://$HUGINN_DOMAIN/api/vms   # 401 (auth required)
curl -s  -o /dev/null -w "%{http_code}\n" http://$HUGINN_DOMAIN/           # 308 (-> https)

# Log in and confirm the audit chain is intact
TOKEN=$(curl -sk -X POST https://$HUGINN_DOMAIN/api/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"<your-admin-password>"}' | jq -r .access_token)
curl -sk https://$HUGINN_DOMAIN/api/audit/verify -H "authorization: Bearer $TOKEN"
# {"intact":true,"rows":12,"legacy_rows":0,"head_hash":"…","last_id":12}
```

A broken chain gives `"intact":false` with a `reason` and the id of the row. A
person who can write to the database can still rewrite the whole chain. See
[audit anchors](security.md#audit-anchors) to detect this.

## Keeping the enrollment token out of shell history

The install command copied from the dashboard places the enrollment token on
the command line, so the shell history keeps a copy of it. Read the token
without echoing it and pass it through a variable instead.

On Linux, read the token silently and export it:

```bash
read -rs TOKEN
export TOKEN
```

Remove the inline `TOKEN=<token>` assignment from the dashboard command before
running it. The installer reads the exported `TOKEN`.

On Windows, read the token with `Read-Host -AsSecureString` and convert the
secure string in memory for the `-Token` parameter:

```powershell
$secure = Read-Host -AsSecureString
$TOKEN = [System.Net.NetworkCredential]::new("", $secure).Password
```

Pass `-Token $TOKEN` in place of the literal token. Setting the token in an
environment variable, for example `$env:TOKEN`, and passing `-Token $env:TOKEN`
also keeps the literal value out of the command history.

## Kubernetes

Manifests live in `deploy/k8s/` (hub, MCP, dashboard, and an example ingress).
They assume an **external PostgreSQL** (set via the `huginn-secrets` Secret) and
are designed to run on any conformant cluster.

```bash
kubectl create namespace huginn

# 1. Secrets (edit with real values first: run openssl rand -hex 32 once
#    for each of the four secret keys).
kubectl -n huginn apply -f deploy/k8s/secret.example.yaml

# 2. Workloads.
kubectl -n huginn apply -f deploy/k8s/hub-deployment.yaml -f deploy/k8s/hub-service.yaml
kubectl -n huginn apply -f deploy/k8s/mcp-deployment.yaml
kubectl -n huginn apply -f deploy/k8s/dashboard-deployment.yaml
kubectl -n huginn apply -f deploy/k8s/hub-networkpolicy.example.yaml

# 3. Ingress (edit host/issuer first).
kubectl -n huginn apply -f deploy/k8s/ingress.example.yaml
```

Notes:

- The hub image runs the Rust `huginn-hub` binary, which applies its embedded
  migrations idempotently on start. `deploy/k8s/` ships no migration Job.
- The hub runs **one replica** with the `Recreate` strategy. Rate limits and
  task events live in memory, so a second pod would not see the tasks created
  on the first one. An update stops the hub for a few seconds.
- The hub reads the client IP from the `X-Forwarded-For` entry that the Ingress
  adds (`HUGINN_TRUST_FORWARDED_FOR=true`). Keep its Service reachable only from
  the Ingress and the MCP pod, as `hub-networkpolicy.example.yaml` does. Set the
  namespace of your ingress controller in that file. To scrape `/metrics`, add
  your monitoring namespace too.
- The dashboard container runs nginx as UID 101 on port 8080 with a read-only
  root filesystem and a size-limited `emptyDir` mounted on `/tmp` (nginx writes
  its pid and temporary files there). Its Service keeps port 80.
- The **dashboard** calls the API **same-origin** by default (empty
  `VITE_HUB_URL` → relative `/api`). Route `/api` (and `/mcp`) to the hub on the
  same host the dashboard is served from and no CORS is needed. Only set
  `VITE_HUB_URL` (and matching `HUGINN_CORS_ORIGINS`) if you deliberately serve
  the dashboard on a *different* origin from the hub.
- The **MCP** server reads `HUGINN_MCP_SERVICE_TOKEN` from `huginn-secrets` and
  talks to the hub over the in-cluster `huginn-hub` Service.

### Production checklist

- Terminate TLS in front of the hub (Ingress / gateway) and keep
  `HUGINN_REQUIRE_TLS=true`.
- Store all secrets in Kubernetes Secrets (never in images or env files), and
  never use one value for two keys.
- Point `HUGINN_DATABASE_URL` at a managed/HA PostgreSQL.
- Set `HUGINN_TARGET_WORKER_VERSION` to a published release tag.

## Worker releases

Tagging `vX.Y.Z` triggers `.github/workflows/release.yml`, which validates the
embedded public key files (it stops before building when `current.pub` has no
key), cross-compiles the Rust worker (`worker-rs/`) into
static musl binaries for `linux/amd64` and `linux/arm64` (via cargo-zigbuild)
and a `windows/amd64` executable, injects the version, generates
`checksums.txt`, and creates the GitHub release as a **draft**. The same pipeline
builds and smoke-tests the `hub-rs/` and `mcp-rs/` container images. CI never
signs and holds no signing secret.

Releases are signed locally on the maintainer workstation once the draft exists:
`scripts/sign-release.sh vX.Y.Z` signs the draft's `checksums.txt` and uploads
`checksums.txt.minisig`. Then publish the release with
`gh release edit vX.Y.Z --draft=false`. Do not sign with a bare `minisign`
command: workers also check the version in the signed comment, which the script
writes. The shipped
`worker-rs/release-keys/current.pub` holds the public key of this project's
releases, and `next.pub` is empty until a key rotation. If you publish your own
releases, replace `current.pub` with your own public key
before you build.
Locally, `deploy/build-artifacts.sh` produces the same artifacts for the
self-hosted `/dist` route. Its `checksums.txt` must be signed there too. Key
rotation is described in [releases.md](releases.md).

To roll a release out to the fleet:

1. tag and push `vX.Y.Z`. The workflow publishes the draft release and the images.
2. sign the draft checksums as above, then publish the release.
3. copy the released binaries into `deploy/artifacts/`, so the self-hosted
   `/dist` serves the same bytes as the release, and sign that manifest too.
4. set `HUGINN_TARGET_WORKER_VERSION` to that tag. The hub's `settings` row is
   the source of truth and the env var only seeds it.
5. the workers pick the new version up at their next heartbeat and update
   themselves, rolling back if the health check fails. The hub skips automatic
   updates when the target version is older than the worker's reported version
   (a deliberate rollback uses the manual update action) and waits six hours
   after a failed or timed-out automatic update toward the same version before
   trying again. A new target is attempted immediately.
