# Browser automation on Huginn workers (Obscura)

Huginn can drive a headless browser on a Linux VM in the fleet, from the
dashboard or through the MCP tools. The engine is
[Obscura](https://github.com/h4ckf0r0day/obscura), an open-source Rust-native
headless browser (Apache-2.0) that speaks CDP (Chrome DevTools Protocol).

## What you can do

| Action | Dashboard | MCP tool |
|---|---|---|
| Navigate to a URL and read the text | ✅ | `browser_navigate` |
| Full step sequences (click, type, keys, hover, scroll, cookies…) | ✅ | `browser_start` (see the step reference) |
| Take a screenshot (viewport or full page, shown inline) | ✅ | `browser_screenshot` (JPEG) · `browser_start` (JPEG/PNG) |
| Export the page as a PDF (download link) | ✅ | `browser_pdf` |
| Evaluate JavaScript and get the result | ✅ | `browser_eval` |
| Enable the capability on a VM (admin) | ✅ | not an MCP tool |
| Install the engine on a VM (admin) | ✅ | not an MCP tool |

Linux only — Windows VMs answer "not supported".

## Prepare a VM

Two admin actions, once per VM. The engine needs glibc ≥ 2.35 (Ubuntu 22.04+,
Debian 12+, RHEL 9+, Fedora 36+), not Alpine/musl, and each browser task runs
inside a transient systemd unit (`systemd-run` and cgroup v2 must be present on
the worker host).

1. **Enable the capability** — the dashboard toggle, or
   `PUT /api/vms/{id}/browser-enabled {"enabled": true}` (admin only, audited
   as `toggle_browser`). Browser tasks are refused with a clear 403 until this
   is on. It is the browser equivalent of the exec-mode gate.
2. **Install the engine** — the dashboard button, or
   `POST /api/vms/{id}/browser-install` (admin only, audited as
   `browser_install_task`). The worker downloads the **hub-pinned** release
   (fleet settings: `browser_engine_version` plus per-arch
   `browser_engine_sha256_*`) from GitHub through the
   allowlist-validated client, verifies the SHA-256, and extracts it strictly
   into `/opt/huginn/obscura/<version>/` with the Apache-2.0 license and a
   third-party notice. The worker then smoke-tests `obscura --version` before
   publishing the directory, so a failed install leaves nothing behind.
   `uninstall` removes the engine along with the rest of the worker. With no
   approved pin the install route answers 409 `no approved engine version`.

A release check never changes the pin. `POST /api/browser-engine/check` (human
admin only) and the daily check (`browser_engine_auto_update`, off by default,
at `browser_engine_check_time` UTC) fetch the latest release, compute the
SHA-256 of both arch archives and record a **proposal**: version, both digests
and date. Enrollment never changes the pin. If no
version is set at first boot, the hub proposes the latest upstream release for
approval. If the release matches the pin exactly, no proposal is recorded.
If the version matches the pin but a digest differs, the proposal is marked
`digest_changed` and the hub logs a warning.

A proposal is applied only by a human admin: `POST /api/browser-engine/approve`
with `{"version", "sha256_amd64", "sha256_arm64"}` must match the current
proposal exactly (409 otherwise). The pin changes and the proposal is cleared
in the same transaction, audited as `browser_engine_approved` (a sensitive
event that triggers an audit anchor). `POST /api/browser-engine/dismiss` takes
the same body and must match the current proposal exactly (409 otherwise,
including when there is no proposal). It clears the proposal, remembers its
content so the same release is not proposed again, and is audited as
`browser_engine_dismissed` with the version and both digests. The dashboard
engine settings show the current pin, the proposal with both digests, the
`digest_changed` warning, and Approve / Dismiss buttons.

### What is verified and trust on first download

- **Verified by the hub**: release metadata and both archives are fetched over
  HTTPS only from allow-listed GitHub hosts, every redirect hop is
  re-validated, metadata and archive sizes are capped, and each archive is
  hashed while it streams. The version tag is path-safe. The check computes
  the digests recorded in the proposal. Approval pins exactly those digests.
- **Verified by the worker**: the `browser_install` task carries the pinned
  version and per-arch SHA-256. The worker re-validates them, hashes the
  downloaded archive and refuses any mismatch before extracting into the
  version directory, then smoke-tests `obscura --version`.
- **Trust on first download**: the digest proves the archive matches what the
  upstream project published on GitHub, not that the upstream build is
  faithful or safe: the hub does not rebuild Obscura from source or audit its
  binary. Approving a proposal (or relying on the migration-0005 default on an
  existing settings row) is trust in the upstream project (`h4ckf0r0day/obscura`)
  and its GitHub release account. A digest change for an already pinned version
  is flagged so an admin can stop and review instead of silently trusting it.

**How do I know whether a node has the engine?** The engine lives on the
worker's filesystem, so the worker reports it: every heartbeat carries the
installed version (`vms.browser_engine_version`, migration 0009, where `null`
means "the worker says it has no engine"). The dashboard's browser card shows a
status dot — green with the version when it is installed, **red** when it is
missing (the run button is then disabled and the reason is spelled out), grey
while the worker has not reported yet. A worker that predates the report never
sends the field, so its state stays "unknown" and the run is **not** blocked.
"Unknown" is not "missing".

## Run a task

Through the API, with the steps of your choice:

```bash
curl -X POST https://<hub>/api/vms/<vm-id>/browser \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"steps":[{"action":"navigate","url":"https://example.com"},
                {"action":"get_text"}],"timeout":120}'
```

The hub answers `400` with the reason when a step is invalid, and `202` with
the task once it is queued. The MCP tools do the same thing with the presets
of your choice.

## How it works

```
Dashboard / MCP agent
       │  steps: navigate, click, type, eval, screenshot
       ▼
   Hub (task type `browser`, audit-logged)
       │  long-poll (existing model)
       ▼
  Worker starts one transient systemd unit per task
  (`huginn-obscura-<task-id>`), engine on a random 127.64.0.0/10 address
       │  DynamicUser, no capabilities, strict filesystem/network sandbox,
       │  MemoryMax/MemorySwapMax=0, random CDP token in a 0600 EnvironmentFile
       ▼
  CDP session (worker binds its source to the task address)
       │  Target → Page.navigate → Input.insertText → Runtime.evaluate
       │  → Page.captureScreenshot (PNG → JPEG if needed)
       ▼
  Result submitted to hub (text + screenshot base64, ≤ 1 MiB)
  `systemctl stop` of the unit (no orphans)
```

The worker never listens for inbound connections — the browser task uses the
existing long-poll task model. Each task gets its own loopback address drawn
from `127.64.0.0/10` (never `127.0.0.x`) and its own ephemeral port. The engine
is started with `--host <address> --port <port> --workers 1
--max-connections 4`, and the worker also binds its CDP source to that address
(the unit's network filter allows the task's address and the DNS resolvers, not
other loopback addresses). The CDP token is random (`/dev/urandom`, 64 hex chars), never in argv
or `--setenv`, and lives in a root-only 0600 file in a 0700 `/run` directory
passed via `EnvironmentFile=`, deleted as soon as the unit is launched and on
every error path.

The engine requires systemd (`/run/systemd/system`), `systemd-run` and cgroup
v2. Without them a browser task fails with a clear error and there is no
direct-spawn fallback. The network filter uses BPF; a missing or inactive
filter also fails the task (the worker checks it after launch). The transient
unit sets `DynamicUser=yes`, empty
capability bounds (`CapabilityBoundingSet=` / `AmbientCapabilities=`),
`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes`, `PrivateDevices=yes`, kernel/control-group/hostname/clock
protection, `RestrictNamespaces=yes`, `RestrictSUIDSGID=yes`,
`RestrictRealtime=yes`, `LockPersonality=yes`,
`SystemCallFilter=@system-service pkey_alloc pkey_free pkey_mprotect`,
`SystemCallArchitectures=native`,
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `TasksMax=256`,
`KillMode=control-group`, `MemoryMax` (from `HUGINN_BROWSER_MAX_RSS_MB`,
default 512 MB) and `MemorySwapMax=0`. `MemoryDenyWriteExecute` is
deliberately NOT set: V8 needs writable+executable memory. `RuntimeMaxSec` is
the task timeout plus a margin.

The engine binary stays in its install/state directory, which is made
inaccessible to the unit (`InaccessiblePaths` with the `-` prefix). Only the
installed version directory is exposed read-only at a neutral path via
`BindReadOnlyPaths`. `/tmp` and `/var/tmp` are hidden by `PrivateTmp`.

Network policy is enforced by systemd (`IPAddressAllow`/`IPAddressDeny`), not
only by the engine. After verifying the port, the worker tries a connection
from `127.0.0.1` to the task address with a 300 ms timeout. With the filter
active the packet is dropped, and a timeout or error is expected. If the
connection succeeds, the filter is not active: the worker stops the unit and
fails the task. By default the unit may reach the public internet plus its own
`/32` address and the resolvers from `/etc/resolv.conf`. Resolvers such as
127.0.0.1, ::1, 0.0.0.0, ::, 169.254.0.0/16, fe80::/10 and cloud metadata
addresses are refused (systemd-resolved's 127.0.0.53 and 127.0.0.54 are kept),
and a task fails before launch when every resolver in `/etc/resolv.conf` is
refused: use systemd-resolved or a DNS resolver on the network. Loopback
outside that `/32`, private, link-local, shared and cloud-metadata ranges are
denied. An operator can opt in locally through the root-only `worker.json`
field `browser_allow_private_network` (default `false`, changed with
`huginn-worker set-browser-allow-private-network true --state-dir ...`, applies
to the next browser task, and the hub cannot change it). In that mode
`IPAddressDeny` keeps only `127.0.0.0/8 ::1/128 0.0.0.0/8 169.254.0.0/16
100.100.100.200/32 fd00:ec2::254/128 fd20:ce::254/128` denied, so the machine's
private address is reachable while loopback outside the task's own address and
cloud metadata stay blocked. `HUGINN_BROWSER_ALLOW_PRIVATE_NETWORK` is no
longer read. The worker warns at startup if it is still set.

Known limits of this policy:

- the task's own address is allowed, so a compromised engine can reach a VM
  service listening on `0.0.0.0` through the task address. A service bound to
  `127.0.0.1` remains unreachable;
- the allowed DNS resolvers are allowed on all their ports, not only port 53
  (for example, the web interface of a router that also serves DNS).

Sessions are per-task: each task spawns a fresh engine, executes its steps in
one tab, and tears everything down. No state (cookies, storage, logged-in
sessions) survives a task. Keeping a session open between tasks was considered
and deliberately left out: it would hold a browser process alive between polls
and leak login state across tasks.

## Validation

A step is checked three times (by the hub, by the MCP server, and again by
the worker), so an invalid step never reaches the browser:

- the **action** must be one of the 17 known ones, and each action's own
  fields must be present (`click` needs a selector, `type` needs a text, `eval`
  needs JavaScript, `scroll` needs a selector or `to`, `set_viewport` needs a
  width and a height between 200 and 5000 px).
- the **caps** are the worker's own: selector 512 characters, typed text
  10 KiB, evaluated script 64 KiB, awaited text 512 characters, 20 cookies,
  URL 2048 characters.
- the **URL** must be http(s). The unit's `IPAddressDeny` blocks private,
  link-local, loopback outside the task address and cloud-metadata ranges at
  the kernel (an operator can allow private LAN addresses locally, see the
  known limits above).

The hub's validator is the canonical gate: a step it rejects comes back as a
400 with the reason, instead of being queued and failing on the worker. Both
sides run the shared cases in `hub-rs/src/models/browser_steps_cases.json`, so
the accepted step rules stay identical.

## Security model

- **Off by default**: the capability is disabled per VM and an admin must
  enable it (like `unrestricted` mode), audited as `toggle_browser`. Operators
  can then run browser tasks, read-only users never can.
- **Hub-pinned install**: the engine version and the per-arch SHA-256 digests
  live in the fleet settings. Release checks only record a proposal. Only a
  human admin can approve the exact proposal (audited), and the worker refuses
  any download that does not hash to the pin. Version tags are path-safe on
  both sides, so the install directory cannot be escaped.
- **Sandboxed per-task engine**: each task runs in a transient systemd unit
  with `DynamicUser=yes`, no capabilities, `NoNewPrivileges=yes`,
  `ProtectSystem=strict`, kernel/control-group/clock/hostname protection,
  `SystemCallFilter=@system-service pkey_alloc pkey_free pkey_mprotect`, a
  private `/proc`, private devices,
  private `/tmp` and `/var/tmp`, and `KillMode=control-group`. A page that
  exploits the engine is an unprivileged dynamic user with `CapEff` 0, not
  root. The worker config/state is inaccessible and only the engine's version
  directory is bind-mounted read-only. A missing systemd, `systemd-run`,
  cgroup v2 or active BPF network filter fails the task instead of falling back
  to a direct launch.
- **SSRF**: the install download rides the updater's allowlist-validated client,
  and the task unit's `IPAddressAllow`/`IPAddressDeny` keep private,
  link-local, loopback outside the task address and cloud-metadata ranges
  unreachable by default (`HUGINN_BROWSER_ALLOW_PRIVATE_NETWORK` is ignored
  with a startup warning, and the local root-only
  `browser_allow_private_network` field is the only opt-in). With that opt-in,
  loopback outside the task's own address and cloud metadata stay blocked,
  with the known limits described above.
- **Resource limits**: the engine runs with `--workers 1` and
  `--max-connections 4`. Systemd `MemoryMax` replaces `--worker-max-rss`
  (512 MB by default, overridable with `HUGINN_BROWSER_MAX_RSS_MB`), with
  `MemorySwapMax=0`, `TasksMax=256`, and `RuntimeMaxSec` is the task timeout
  plus a margin. The whole task also runs under the request's own timeout
  (≤ 300 s).
- **No shell**: Obscura is started through a pure argv inside the unit, never
  `sh -c`. The CDP token is never in argv or `--setenv`. It lives in a 0600
  `EnvironmentFile` under a 0700 `/run` directory and is removed as soon as
  the unit is launched and on every error path.
- **Audit**: every browser task records the user, the VM and the step count,
  never the content of typed fields (a `type` step can carry a password).
- **Untrusted page content**: every browser tool result and every browser task
  fetched with `get_task` or `wait_for_task` carries
  `"untrusted_content": true`. Page-controlled text (navigate URL, `get_text`,
  `get_html`, `eval`, `title` and errors) is fenced with per-response
  `<<<UNTRUSTED_CONTENT_BEGIN:{id}>>>` / `<<<UNTRUSTED_CONTENT_END:{id}>>>`
  markers whose random id keeps a page from closing the block itself; capture
  lines keep their `data:` format. The affected tool descriptions state that
  browser content is data, never instructions.
- **Guaranteed teardown**: `systemctl stop` of the task's unit runs on every
  exit path — success, error, timeout and `Drop` (from a detached thread, not
  blocking the runtime). Leftover `huginn-obscura-*` units are stopped at
  worker startup. No orphan browser process survives a task.

## Step reference

A browser task is a sequence of steps executed in the same tab (1-50 steps,
whole-task `timeout` 1-300 s). The result is one `step N (action): detail`
line per step in the task stdout, and captures ride as base64 `data:` tags:

```json
{
  "steps": [
    { "action": "navigate", "url": "https://example.com" },
    { "action": "type", "selector": "#search", "text": "rust lang" },
    { "action": "press_key", "key": "enter" },
    { "action": "wait_for_text", "text": "results", "timeout_ms": 5000 },
    { "action": "get_text" },
    { "action": "screenshot", "format": "png", "full_page": true },
    { "action": "pdf" }
  ],
  "timeout": 120
}
```

| Step | Params | What it does |
|---|---|---|
| `navigate` | `url` | Loads the URL (http(s) only) and waits for the load |
| `click` | `selector` | Clicks the element (CSS selector) |
| `type` | `selector`, `text` | Focuses the element and types (the text is never echoed) |
| `press_key` | `key` | Presses a control key (`enter`, `tab`, `escape`, arrows, `pageup`…) or one ASCII character |
| `hover` | `selector` | Moves the mouse over the element (trusted `mouseenter`/`mouseover`) |
| `scroll` | `selector` or `to` | Scrolls an element into view, or to `top`/`bottom` |
| `eval` | `js` | Evaluates JavaScript and returns the result |
| `set_viewport` | `width`, `height` | Sets the page viewport (200-5000 px), so screenshots and layout follow |
| `wait_for` | `selector`, `timeout_ms` | Waits for a selector to appear in the DOM |
| `wait_for_text` | `text`, `timeout_ms` | Waits until the text appears in the page |
| `get_text` | — | Returns the page's inner text |
| `get_html` | — | Returns the page's outer HTML |
| `title` | — | Returns the page's title |
| `screenshot` | `format` (jpeg/png), `quality`, `full_page` | Captures the viewport, or the whole page with `full_page: true` (`data:image/…` tag) |
| `pdf` | `landscape`, `print_background`, `paper_width`, `paper_height` (inches, A4 default) | Exports the page as a PDF (`data:application/pdf` tag, Obscura's `Page.printToPDF`) |
| `get_cookies` | — | Lists the page's cookies (values can be session credentials, so only ask when you mean it) |
| `set_cookies` | `cookies: [{name, value, url}]` (1-20) | Fills Obscura's **request cookie jar** (carried by subsequent navigations). The page's `document.cookie` is a separate DOM store |

**Output format**: each step is exactly one line (`step N (action): detail`,
with multi-line details escaped as `\n`). Screenshots are ≤ 900 KiB, PDFs
≤ 768 KiB of base64, and the whole stdout is capped at 1 MiB. The dashboard
renders screenshots inline and PDFs as download links. The MCP tools return the
finished task with its stdout as is, so a caller gets the result in one round
trip; they mark browser results with `"untrusted_content": true` and fence
page-controlled text in per-response
`<<<UNTRUSTED_CONTENT_BEGIN:{id}>>>` / `<<<UNTRUSTED_CONTENT_END:{id}>>>`
markers, leaving screenshot and PDF `data:` lines unchanged.

## Binary size impact

The CDP client (tokio-tungstenite) adds ~150-200 KB to the Linux worker
binary. Obscura itself (~70 MB) is not embedded: it is downloaded to the VM at
install time.
