import { useMemo, useState } from "react";
import { motion } from "framer-motion";
import {
  useCreateMcpToken,
  useMcpTokens,
  useMe,
  useRevokeMcpToken,
  useSetMcpTokenProfile,
  useUpdateMcpToken,
} from "../api/hooks";
import type { McpTokenCreated, RateProfile } from "../api/types";
import { Modal } from "../components/Dialog";
import { useToast } from "../components/Toast";
import { Spinner } from "../components/Spinner";
import { fmtTime } from "../lib/format";

const DOCS_URL = "https://github.com/Sunderrrr/Huginn/blob/main/docs/mcp-agents.md";

type ClientId = "claude-code" | "claude-desktop" | "cursor" | "continue" | "raw";

const CLIENTS: { id: ClientId; label: string; hint: string }[] = [
  { id: "claude-code", label: "Claude Code", hint: "CLI — run this command" },
  { id: "claude-desktop", label: "Claude Desktop", hint: "claude_desktop_config.json" },
  { id: "cursor", label: "Cursor", hint: ".cursor/mcp.json" },
  { id: "continue", label: "Continue", hint: "~/.continue/config.json" },
  { id: "raw", label: "Hermes / generic", hint: "any MCP-compatible agent" },
];

function buildConfig(client: ClientId, url: string, token: string): string {
  const auth = `Bearer ${token}`;
  switch (client) {
    case "claude-code":
      // The name and URL are positional args (there is no --url flag); options
      // come first, then `<name> <url>`.
      return [
        "claude mcp add --transport http \\",
        `  huginn ${url} \\`,
        `  --header "Authorization: ${auth}"`,
      ].join("\n");
    case "continue":
      return JSON.stringify(
        { mcpServers: [{ name: "huginn", transport: { type: "streamable-http", url, headers: { Authorization: auth } } }] },
        null,
        2,
      );
    default:
      return JSON.stringify({ mcpServers: { huginn: { url, headers: { Authorization: auth } } } }, null, 2);
  }
}

const RATE_PROFILES: RateProfile[] = ["human", "agent", "batch"];

export function AccessTokensPage() {
  const { data: tokens, isLoading, error: tokensError } = useMcpTokens();
  const { data: me } = useMe();
  const create = useCreateMcpToken();
  const revoke = useRevokeMcpToken();
  const update = useUpdateMcpToken();
  const setProfile = useSetMcpTokenProfile();
  const toast = useToast();
  const isAdmin = me?.role === "admin";

  const [name, setName] = useState("");
  const [allowedIp, setAllowedIp] = useState("");
  const [expiresDays, setExpiresDays] = useState(90);
  const [created, setCreated] = useState<McpTokenCreated | null>(null);
  const [client, setClient] = useState<ClientId>("claude-code");
  const [reveal, setReveal] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editIp, setEditIp] = useState("");

  const endpoint = `${window.location.origin}/mcp`;
  const config = useMemo(
    () => (created ? buildConfig(client, endpoint, created.token) : ""),
    [client, endpoint, created],
  );
  // What's shown on screen: the token is masked (like the field above) unless
  // revealed. The copy button always copies the real, full config.
  const shownConfig = useMemo(
    () =>
      !created || reveal
        ? config
        : config.replaceAll(created.token, `****${created.token.slice(-8)}`),
    [config, created, reveal],
  );

  const copy = (text: string, what = "copied") => {
    navigator.clipboard?.writeText(text);
    toast("ok", what);
  };

  async function onCreate() {
    if (create.isPending || !name.trim()) return;
    try {
      const t = await create.mutateAsync({
        name: name.trim(),
        allowed_ip: allowedIp.trim() || null,
        expires_in_days: expiresDays,
      });
      setCreated(t);
      setReveal(false);
      setName("");
      setAllowedIp("");
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "could not create token");
    }
  }

  async function saveIp(id: string) {
    if (update.isPending) return;
    try {
      await update.mutateAsync({ id, allowed_ip: editIp.trim() || null });
      setEditingId(null);
      toast("ok", "IP restriction updated");
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "invalid IP / CIDR");
    }
  }

  async function saveProfile(id: string, rateProfile: RateProfile) {
    if (setProfile.isPending) return;
    try {
      await setProfile.mutateAsync({ id, rate_profile: rateProfile });
      toast("ok", "rate profile updated");
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "could not update profile");
    }
  }

  if (isLoading) return <Spinner />;

  return (
    <div>
      <div className="eyebrow">security</div>
      <h1 className="display" style={{ fontSize: 28, letterSpacing: "0.08em", marginBottom: 6 }}>
        MCP Tokens
      </h1>
      <p className="muted tiny" style={{ marginBottom: 22, maxWidth: 640, lineHeight: 1.6 }}>
        Create a token to connect an MCP agent (Claude, Hermes, Cursor…). Each token is
        yours: actions run as <b>you</b> and appear under your name in the audit log.
        Make one per agent/machine and revoke any you no longer use.{" "}
        <a href={DOCS_URL} target="_blank" rel="noreferrer" style={{ color: "var(--ember-soft)" }}>
          full docs ›
        </a>
      </p>

      {tokensError && (
        <div role="alert" className="tiny" style={{ color: "var(--blood)", marginBottom: 16 }}>
          could not load tokens —{" "}
          {tokensError instanceof Error ? tokensError.message : "request failed"}
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0,1fr)", gap: 20, maxWidth: 760 }}>
        {/* Create */}
        <motion.div className="panel panel--bracket" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} style={{ padding: 20 }}>
          <div className="eyebrow" style={{ marginBottom: 14 }}>new token</div>
          <div className="row" style={{ gap: 10, alignItems: "flex-end" }}>
            <div className="grow">
              <label className="lbl">Name</label>
              <input
                className="field"
                placeholder="e.g. my-laptop, hermes-prod"
                value={name}
                onChange={(e) => setName(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && onCreate()}
              />
            </div>
            <div style={{ width: 200 }}>
              <label className="lbl">Allowed IP / CIDR (optional)</label>
              <input
                className="field"
                placeholder="any — e.g. 203.0.113.7"
                value={allowedIp}
                onChange={(e) => setAllowedIp(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && onCreate()}
              />
            </div>
            <div style={{ width: 120 }}>
              <label className="lbl" htmlFor="mcp-token-lifetime">
                Valid for
              </label>
              <select
                id="mcp-token-lifetime"
                className="field"
                value={expiresDays}
                onChange={(e) => setExpiresDays(Number(e.target.value))}
              >
                <option value={30}>30 days</option>
                <option value={60}>60 days</option>
                <option value={90}>90 days</option>
              </select>
            </div>
            <button
              className="btn btn--primary"
              onClick={onCreate}
              disabled={create.isPending || !name.trim()}
              aria-busy={create.isPending}
              aria-label="Create ›"
            >
              {create.isPending ? <Spinner aria-hidden /> : "Create ›"}
            </button>
          </div>
          <div className="muted tiny" style={{ marginTop: 10 }}>
            Bind a token to one machine: if set, it only works from that IP (or CIDR
            range). Leave blank to allow any source. Editable later. Tokens expire
            after the chosen lifetime and stop working if your credentials change.
          </div>
        </motion.div>

        {/* Existing tokens */}
        <motion.div className="panel" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.05 }} style={{ overflow: "hidden" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>Name</th>
                {isAdmin && <th>Owner</th>}
                <th>Profile</th>
                <th>Allowed IP</th>
                <th>Created</th>
                <th>Last used</th>
                <th>Expires</th>
                <th>Status</th>
                <th style={{ textAlign: "right" }}>—</th>
              </tr>
            </thead>
            <tbody>
              {tokens?.map((t) => (
                <tr key={t.id} style={{ cursor: "default" }}>
                  <td style={{ fontWeight: 600 }}>{t.name}</td>
                  {isAdmin && <td className="muted tiny">{t.owner_username}</td>}
                  <td className="tiny">
                    {isAdmin ? (
                      <select
                        aria-label={`rate profile for ${t.name}`}
                        className="field"
                        style={{ height: 28, width: 100, padding: "2px 8px" }}
                        value={t.rate_profile}
                        disabled={setProfile.isPending && setProfile.variables?.id === t.id}
                        onChange={(e) => saveProfile(t.id, e.target.value as RateProfile)}
                      >
                        {RATE_PROFILES.map((profile) => (
                          <option key={profile} value={profile}>
                            {profile}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <span className="muted">{t.rate_profile ?? "agent"}</span>
                    )}
                  </td>
                  <td className="tiny">
                    {editingId === t.id ? (
                      <div className="row" style={{ gap: 6 }}>
                        <input
                          className="field"
                          style={{ height: 28, width: 150, padding: "2px 8px" }}
                          placeholder="any"
                          autoFocus
                          value={editIp}
                          onChange={(e) => setEditIp(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") saveIp(t.id);
                            if (e.key === "Escape") setEditingId(null);
                          }}
                        />
                        <button
                          className="btn btn--sm btn--primary"
                          onClick={() => saveIp(t.id)}
                          disabled={update.isPending && update.variables?.id === t.id}
                          aria-busy={update.isPending && update.variables?.id === t.id}
                          aria-label="save"
                        >
                          {update.isPending && update.variables?.id === t.id ? <Spinner aria-hidden /> : "save"}
                        </button>
                        <button className="btn btn--sm btn--ghost" onClick={() => setEditingId(null)}>×</button>
                      </div>
                    ) : t.owner_id === me?.id ? (
                      <button
                        className="btn btn--ghost btn--sm"
                        title="Edit IP restriction"
                        onClick={() => {
                          setEditingId(t.id);
                          setEditIp(t.allowed_ip ?? "");
                        }}
                        style={{ color: t.allowed_ip ? "var(--signal)" : "var(--dim)" }}
                      >
                        {t.allowed_ip ?? "any"} ✎
                      </button>
                    ) : (
                      <span className="muted">{t.allowed_ip ?? "any"}</span>
                    )}
                  </td>
                  <td className="muted tiny">{fmtTime(t.created_at)}</td>
                  <td className="muted tiny">{t.last_used_at ? fmtTime(t.last_used_at) : "never"}</td>
                  <td className="muted tiny">{fmtTime(t.expires_at)}</td>
                  <td className="tiny">
                    <span
                      style={{
                        color:
                          t.status === "active"
                            ? "var(--signal)"
                            : t.status === "expired"
                              ? "var(--dim)"
                              : "var(--danger, #e5484d)",
                      }}
                    >
                      {t.status}
                    </span>
                    {t.status !== "active" && (
                      <div className="muted tiny">recreate the token</div>
                    )}
                  </td>
                  <td style={{ textAlign: "right" }}>
                    {t.owner_id === me?.id && (
                      <button
                        className="btn btn--danger btn--sm"
                        disabled={revoke.isPending && revoke.variables === t.id}
                        aria-busy={revoke.isPending && revoke.variables === t.id}
                        aria-label="Revoke"
                        onClick={async () => {
                          if (!confirm(`Revoke token "${t.name}"? Agents using it stop working.`)) return;
                          if (revoke.isPending) return;
                          try {
                            await revoke.mutateAsync(t.id);
                            toast("ok", "token revoked");
                          } catch (err) {
                            toast("err", err instanceof Error ? err.message : "failed");
                          }
                        }}
                      >
                        {revoke.isPending && revoke.variables === t.id ? <Spinner aria-hidden /> : "Revoke"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {tokens?.length === 0 && <div style={{ padding: 32 }} className="muted tiny">No MCP tokens yet.</div>}
        </motion.div>
      </div>

      {/* Show the new token + ready-to-paste config (once) */}
      <Modal open={!!created} onClose={() => setCreated(null)} title="MCP token created" width={680}>
        {created && (
          <div>
            <p className="muted tiny" style={{ marginBottom: 12 }}>
              Copy this now — the token is shown only once and expires{" "}
              {fmtTime(created.expires_at)}.
              {created.allowed_ip
                ? ` It only works from ${created.allowed_ip}.`
                : " It works from any IP (set a restriction in the list to pin it)."}
            </p>

            <label className="lbl">Token</label>
            <div className="row" style={{ gap: 8, alignItems: "stretch", marginBottom: 18 }}>
              <div className="codeblock grow" style={{ userSelect: "all", padding: "9px 12px", color: reveal ? "var(--ember-soft)" : "var(--dim)" }}>
                {reveal ? created.token : `****${created.token.slice(-8)}`}
              </div>
              <button className="btn btn--sm" onClick={() => setReveal((v) => !v)}>{reveal ? "hide" : "reveal"}</button>
              <button className="btn btn--sm" onClick={() => copy(created.token, "token copied")}>copy</button>
            </div>

            <div className="eyebrow" style={{ marginBottom: 8 }}>setup</div>
            <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              {CLIENTS.map((c) => (
                <button key={c.id} className={`btn btn--sm ${client === c.id ? "btn--primary" : "btn--ghost"}`} onClick={() => setClient(c.id)}>
                  {c.label}
                </button>
              ))}
            </div>
            <div className="muted tiny" style={{ marginBottom: 8 }}>{CLIENTS.find((c) => c.id === client)?.hint}</div>
            <div style={{ position: "relative" }}>
              <pre className="codeblock" style={{ margin: 0, maxHeight: 320 }}>{shownConfig}</pre>
              <button className="btn btn--sm" style={{ position: "absolute", top: 8, right: 8 }} onClick={() => copy(config, "config copied")}>
                copy config
              </button>
            </div>

            <div className="row" style={{ justifyContent: "flex-end", marginTop: 18 }}>
              <button className="btn btn--primary" onClick={() => setCreated(null)}>Done</button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
