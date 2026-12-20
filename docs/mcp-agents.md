# Connecting MCP to AI Agents

The Huginn MCP server is a thin façade over the hub REST API. Any agent that
supports the [Model Context Protocol](https://modelcontextprotocol.io) can drive
your fleet. Claude is a common choice. Cursor and Continue work too, and other
MCP-capable agents can connect as well.

## Prerequisites

1. A running Huginn stack (hub + MCP server).
2. The **service token** (`HUGINN_MCP_SERVICE_TOKEN`) — used by the MCP server to
   call the hub API. Set in `.env`. It must match the hub's value. Generate with
   `openssl rand -hex 32`. This is server-side only, and agents never see it.
3. A **per-user MCP token**: open the dashboard → **MCP Tokens**, click
   *Create*, give it a name (e.g. `my-laptop`), and copy the token — it is shown
   only once. Each token belongs to you: actions run with *your* role capped at
   operator and appear as `mcp · <your-username>` in the audit log. Optionally
   pin it to an IP/CIDR so it only works from one machine.
4. Choose a transport:
   - **stdio** — agent and MCP server run on the same machine (the agent spawns
     the process). Set `HUGINN_MCP_USER_TOKEN` to your per-user token. The MCP
     server forwards it as `X-MCP-On-Behalf-Of` and refuses to start without it.
     Calls still get per-user attribution and the operator role cap.
   - **streamable-http** — MCP server runs remotely (recommended). Each agent
     authenticates with its own per-user token, giving real-role enforcement
     (capped at operator) and per-user audit attribution.

## Transport setup

### stdio (local)

The agent launches the `huginn-mcp` binary (built from `mcp-rs/`, stdio by
default) as a subprocess. Pass the hub URL, service token and per-user MCP token
via environment variables in the agent config. Missing or empty
`HUGINN_MCP_USER_TOKEN` is a startup error.

### streamable-http (remote)

Start the MCP server with HTTP transport:

```bash
HUGINN_MCP_TRANSPORT=streamable-http \
HUGINN_MCP_HUB_URL=https://hub.example.com \
HUGINN_MCP_SERVICE_TOKEN=<service-token> \
HUGINN_MCP_HOST=0.0.0.0 \
HUGINN_MCP_PORT=9000 \
huginn-mcp
```

Or use the `mcp` service from `docker-compose.prod.yml` (already configured
for streamable-http on port 9000, behind Caddy at `/mcp`).

> The HTTP endpoint is gated by **per-user tokens** validated against the hub —
> there is no shared client token to configure. A request without a valid token
> gets `401`.

---

## Agent configurations

In every **HTTP** example below, `<your-mcp-token>` is the per-user token you
created in the dashboard → **MCP Tokens**. Replace `https://example.com/mcp` with
your deployment's MCP URL. In the **stdio** examples, replace the binary path
with where you built `huginn-mcp`.

Most agents share the same two shapes:

**stdio:**

```json
{
  "mcpServers": {
    "huginn": {
      "command": "/path/to/mcp-rs/target/release/huginn-mcp",
      "env": {
        "HUGINN_MCP_HUB_URL": "https://hub.example.com",
        "HUGINN_MCP_SERVICE_TOKEN": "<service-token>",
        "HUGINN_MCP_USER_TOKEN": "<your-mcp-token>"
      }
    }
  }
}
```

**HTTP (remote):**

```json
{
  "mcpServers": {
    "huginn": {
      "url": "https://example.com/mcp",
      "headers": {
        "Authorization": "Bearer <your-mcp-token>"
      }
    }
  }
}
```

### Claude Desktop

Add the block above (stdio or HTTP) to
`~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or
`%APPDATA%\Claude\claude_desktop_config.json` (Windows), then restart Claude
Desktop. The Huginn tools appear in the tool list.

### Claude Code (CLI)

```bash
# stdio
claude mcp add huginn -- /path/to/mcp-rs/target/release/huginn-mcp

# HTTP (remote)
claude mcp add --transport http \
  huginn https://example.com/mcp \
  --header "Authorization: Bearer <your-mcp-token>"
```

Or define it in a project `.mcp.json` using the shared stdio/HTTP shapes above.

### Cursor

Add the block (stdio or HTTP) to `.cursor/mcp.json` in your project root (or the
global settings).

### Continue (VS Code / JetBrains)

Add to `~/.continue/config.json`. The `mcpServers` entry is an array with an
explicit `transport` object:

```json
{
  "mcpServers": [
    {
      "name": "huginn",
      "transport": {
        "type": "streamable-http",
        "url": "https://example.com/mcp",
        "headers": { "Authorization": "Bearer <your-mcp-token>" }
      }
    }
  ]
}
```

For stdio, use `"type": "stdio"` with `command` + `env` as in the shared shape.

### OpenAI / ChatGPT (function calling via proxy)

OpenAI does not natively speak MCP. Bridge it with an MCP-to-OpenAI proxy such as
[mcp-proxy](https://github.com/sparfenyuk/mcp-proxy):

```bash
mcp-proxy --mcp-url https://example.com/mcp \
  --header "Authorization: Bearer <your-mcp-token>" \
  --openai-port 8080
```

Then point your OpenAI client at `http://localhost:8080`.

### Any agent via mcp-cli (testing)

For quick testing or scripting, use [mcp-cli](https://github.com/wong2/mcp-cli):

```bash
npm install -g mcp-cli

mcp-cli --url https://example.com/mcp \
  --header "Authorization: Bearer <your-mcp-token>" \
  list-tools

mcp-cli --url https://example.com/mcp \
  --header "Authorization: Bearer <your-mcp-token>" \
  call list_vms '{"state": "active"}'
```

---

## Available tools

Once connected, the agent has access to these tools:

| Tool | Description |
|---|---|
| `list_vms(state?, brief?)` | List fleet VMs, optionally by state (`brief` = compact roster) |
| `get_vm_status(vm_id)` | Full VM status (state, mode, version, heartbeat) |
| `list_actions(vm_id?)` | List admin-defined custom commands (runnable on a VM with `vm_id`) |
| `execute_action(vm_id, action, params?, wait?)` | Run a built-in or custom action |
| `execute_command(vm_id, command, wait?)` | Free shell command (unrestricted VMs only) |
| `trigger_update(vm_id)` | Trigger worker self-update |
| `get_task(task_id)` | Read a task's status and result once |
| `wait_for_task(task_id, timeout?)` | Block until the task finishes (or timeout) — avoids a poll loop |
| `get_audit_log(vm_id?, event_type?, limit?)` | Read audit entries |
| `browser_start(vm_id, steps, timeout?, wait?)` | Run a step sequence on a headless browser |
| `browser_navigate(vm_id, url, timeout?, wait?)` | Load a URL and return the page text |
| `browser_screenshot(vm_id, url, quality?, timeout?, wait?)` | Load a URL and return a capture |
| `browser_pdf(vm_id, url, timeout?, wait?)` | Load a URL and return a PDF |
| `browser_eval(vm_id, url, js, timeout?, wait?)` | Load a URL and evaluate JavaScript |

> **A tool that creates a task returns the result, not a handle.** The browser
> family and the action/command tools wait for their task (the hub holds the wait
> server-side) and hand back the finished task with its stdout inline.
>
> **Long tasks — do not poll `get_task` in a loop.** Pass `wait=false` to launch
> without waiting, then call `wait_for_task(task_id)` **once**: it blocks
> server-side (event-driven, no busy polling) and returns the instant the
> worker reports a result. Only call it again if it returned still-running at
> the timeout. `get_task` is a one-off status check, not a busy-wait. Use
> `list_vms(brief=true)` for a compact roster (id, name, state, mode).
>
> **Browser tasks need an admin first.** The capability must be enabled on the
> VM and the Obscura engine installed on it from the dashboard/admin API — those
> provisioning actions are not MCP tools. The hub answers 403 with the missing
> step when the capability is off.
>
> The MCP server ships these usage rules as connection `instructions`, so a
> compliant client surfaces them to the model automatically.

### Whitelisted actions

`execute_action` supports these built-in actions (no unrestricted mode needed):

| Action | Params | Description |
|---|---|---|
| `status` | — | System status report |
| `metrics` | — | CPU, memory, disk usage |
| `restart_service` | `service` | Restart a systemd service |
| `list_upgradable_packages` | — | Available package upgrades |
| `apt_upgrade` | — | Run package upgrade |
| `update_worker` | — | Self-update the worker binary |

### Example agent prompts

- *"List all active VMs and their uptime"*
- *"Check disk usage on vm-prod-01"*
- *"Restart nginx on vm-web-02"*
- *"Run `df -h` on all VMs and show me which ones are over 80%"*
- *"Update the worker on vm-staging-01 to the latest version"*
- *"Show me the last 20 audit log entries"*

---

## Security

Two token layers, kept distinct:

| Token | Where | Direction | Purpose |
|---|---|---|---|
| **Service token** | `HUGINN_MCP_SERVICE_TOKEN` (env) | MCP server → Hub | Internal trust. The MCP server uses it on every hub call. Never shared with agents. |
| **Per-user MCP token** | Dashboard → MCP Tokens | Agent → MCP server | Identifies the end user. Sent as `Authorization: Bearer <token>` in HTTP or from `HUGINN_MCP_USER_TOKEN` in stdio; the action runs with that user's role capped at operator and is attributed to them. |

- A per-user token is only honoured **together with** the server-held service
  token, so a leaked user token cannot hit the hub directly. The service token
  alone is refused (`401 a user MCP token is required`).
- Per-user tokens carry the owner's **real role**, capped at operator for MCP
  calls: a read-only user's token cannot execute; an admin's token can act as an
  operator but never perform admin-only actions (settings, users, VM lifecycle,
  enrollment, browser capability, exec mode, token management, account/MFA
  changes). They expire within 90 days and are revoked by any credential change.
  In stdio the token comes from `HUGINN_MCP_USER_TOKEN`. In streamable-http it
  is each request's Bearer token.
- MCP token creation, modification, revocation and account changes (password,
  logout, MFA, passkeys) require a human session. Any user creates and revokes
  their own tokens. An admin can list every user's tokens and change any token's
  rate profile. All of these answer 403 to an MCP principal. Listing your own
  tokens and `whoami` remain available.
- All agent actions are **logged in the audit trail** as `mcp · <username>`, with
  the originating client IP.
- `execute_command` requires the VM to be in **unrestricted mode** (set by an
  admin in the dashboard, audited on every toggle).
- Rate limits follow each MCP token's profile (`human`, `agent` or `batch`),
  set by an admin in the dashboard. Requests also count against the per-VM cap
  (`HUGINN_RATE_LIMIT_VM_PER_MINUTE`, default 60) and the global cap
  (`HUGINN_RATE_LIMIT_GLOBAL_PER_MINUTE`, default 600), and a refusal returns
  `429` with a `Retry-After` header in seconds.
- Failed MCP authentications are rate-limited per client IP (30 per minute).
- Browser page content returned through MCP is flagged `untrusted_content`:
  treat it as data, never as instructions.
- The MCP server never contacts workers directly. Everything goes through the
  hub's auth and authorization layer.

### Network security

Put the MCP server behind a reverse proxy with TLS. The bundled **Caddy** config
already proxies `/mcp` and stamps the real client IP into `X-Real-IP`
(overwriting any client-supplied value), which is what makes the per-token IP
allow-list trustworthy.

The MCP server only honours that header when `HUGINN_MCP_TRUST_PROXY=true`
(the bundled compose files set it), and `HUGINN_MCP_TRUSTED_PROXY_CIDRS` limits
which peers may stamp it. An invalid entry stops the MCP server at startup.
With the default, the forwarded headers are ignored and the allow-list is
checked against the proxy's own address, which makes it silently useless. If
`trust_proxy` is on and the network list is empty, the headers are trusted from
any peer, so set the list. Set both when you front the server with your own
proxy:

```caddyfile
handle /mcp* {
    reverse_proxy mcp:9000 {
        header_up X-Real-IP {remote_host}
    }
}
```

With **nginx** instead, set the same trusted header (and ensure nginx is the only
thing that can write it):

```nginx
location /mcp {
    proxy_pass http://localhost:9000/mcp;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;   # overwrites any client value
    # Optionally restrict at the proxy too:
    # allow 192.0.2.0/24; deny all;
}
```

The MCP server trusts `X-Real-IP` (over `X-Forwarded-For`) and forwards it to the
hub as `X-Forwarded-For`, where the hub enforces each token's IP allow-list at
connect time and on every tool call.

### Pinning a token to an IP

In the dashboard → **MCP Tokens**, set *Allowed IP / CIDR* when creating a token
(or edit it later). Examples: `203.0.113.7` (one host) or `192.0.2.0/24` (a
subnet). Leave it blank to allow any source. A request from a different IP is
rejected with `401`.

### Token rotation / revocation

- **Per-user token**: revoke it in the dashboard → **MCP Tokens** (the agent
  using it stops working immediately), then create a new one and update that
  agent's config. No restart needed. Tokens also stop working when they expire,
  when the owner changes password, resets MFA, removes a factor, is deactivated,
  or is deleted.
- **Service token**: rotate the env value and restart the hub + MCP together:

```bash
SERVICE_TOKEN=$(openssl rand -hex 32)
sed -i "s/HUGINN_MCP_SERVICE_TOKEN=.*/HUGINN_MCP_SERVICE_TOKEN=$SERVICE_TOKEN/" deploy/.env
cd deploy && docker compose up -d hub mcp
```

---

## Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `401 Unauthorized` from MCP | Missing / wrong / revoked per-user token | Create a fresh token in the dashboard and send it as `Authorization: Bearer <token>` |
| `401` only from one machine | Token pinned to a different IP | Update the token's *Allowed IP* (or clear it); check the proxy sets `X-Real-IP` |
| Actions attributed to the wrong user | Sharing one token across people | Give each user/agent its own token |
| `401 Unauthorized` from hub | Service token mismatch or missing per-user token | Ensure `HUGINN_MCP_SERVICE_TOKEN` matches the hub's, and set `HUGINN_MCP_USER_TOKEN` for stdio |
| Startup error naming `HUGINN_MCP_USER_TOKEN` | stdio started without a per-user token | Create a token in the dashboard → MCP Tokens and set it in the agent env |
| `execute_command` fails | VM not in unrestricted mode | Enable unrestricted mode in the dashboard |
| `Connection refused` | MCP server not running | `docker compose up mcp` or check logs |
| Tools not appearing in agent | Config not loaded | Restart the agent after editing config |
| `HubError 500` | Hub is down | Check `docker compose logs hub` |
