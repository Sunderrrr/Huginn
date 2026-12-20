import { motion } from "framer-motion";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import {
  useApproveBrowserEngine,
  useDismissBrowserEngine,
  useSettings,
  useUpdateSettings,
} from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { useToast } from "../components/Toast";
import { Spinner } from "../components/Spinner";
import type { Settings } from "../api/types";
import { fmtTime } from "../lib/format";

export function SettingsPage() {
  const { user } = useAuth();
  const { data: settings, error: settingsError } = useSettings();
  const update = useUpdateSettings();
  const approveEngine = useApproveBrowserEngine();
  const dismissEngine = useDismissBrowserEngine();
  const toast = useToast();
  const isAdmin = user?.role === "admin";

  // Fleet
  const [version, setVersion] = useState("");
  const [repo, setRepo] = useState("");
  const [domains, setDomains] = useState("");
  const [autoUpdate, setAutoUpdate] = useState(false);
  const [enrollmentUrl, setEnrollmentUrl] = useState("");

  // Browser engine auto-update (Obscura)
  const [engineAutoUpdate, setEngineAutoUpdate] = useState(false);
  const [engineCheckTime, setEngineCheckTime] = useState("03:00");

  // SSO / OIDC
  const [oidcEnabled, setOidcEnabled] = useState(false);
  const [oidcProviderName, setOidcProviderName] = useState("SSO");
  const [oidcIssuer, setOidcIssuer] = useState("");
  const [oidcClientId, setOidcClientId] = useState("");
  const [oidcClientSecret, setOidcClientSecret] = useState("");
  const [oidcRedirectUrl, setOidcRedirectUrl] = useState("");
  const [oidcPostLoginRedirect, setOidcPostLoginRedirect] = useState("");

  // LDAP
  const [ldapEnabled, setLdapEnabled] = useState(false);
  const [ldapServerUrl, setLdapServerUrl] = useState("");
  const [ldapBindDn, setLdapBindDn] = useState("");
  const [ldapBindPassword, setLdapBindPassword] = useState("");
  const [ldapUserSearchBase, setLdapUserSearchBase] = useState("");
  const [ldapUserSearchFilter, setLdapUserSearchFilter] = useState("");
  const [ldapStartTls, setLdapStartTls] = useState(false);
  const [ldapUseLdaps, setLdapUseLdaps] = useState(false);

  // Notifications
  const [notifEnabled, setNotifEnabled] = useState(false);
  const [discordUrl, setDiscordUrl] = useState("");
  const [genericUrl, setGenericUrl] = useState("");
  const [notifyOffline, setNotifyOffline] = useState(true);
  const [notifyRecovered, setNotifyRecovered] = useState(false);
  const [notifyTaskFailure, setNotifyTaskFailure] = useState(false);
  const [extendedError, setExtendedError] = useState<string | null>(null);

  useEffect(() => {
    if (settings) {
      setVersion(settings.target_worker_version);
      setRepo(settings.target_release_repo);
      setDomains(settings.allowed_release_domains.join(", "));
      setAutoUpdate(!!settings.auto_update_enabled);
      setEnrollmentUrl(settings.enrollment_base_url || "");
      setEngineAutoUpdate(!!settings.browser_engine_auto_update);
      const t = settings.browser_engine_check_time;
      if (typeof t === "string" && t) setEngineCheckTime(t);
    }
  }, [settings]);

  // Extended settings from API (OIDC/LDAP/notifications, admin-only fields).
  useEffect(() => {
    if (!isAdmin) return;
    api
      .get<Record<string, unknown>>("/api/settings")
      .then((s) => {
        setExtendedError(null);
        if (s.oidc_enabled !== undefined) {
          setOidcEnabled(!!s.oidc_enabled);
          setOidcProviderName((s.oidc_provider_name as string) || "SSO");
          setOidcIssuer((s.oidc_issuer as string) || "");
          setOidcClientId((s.oidc_client_id as string) || "");
          setOidcRedirectUrl((s.oidc_redirect_url as string) || "");
          setOidcPostLoginRedirect((s.oidc_post_login_redirect as string) || "");
        }
        if (s.ldap_enabled !== undefined) {
          setLdapEnabled(!!s.ldap_enabled);
          setLdapServerUrl((s.ldap_server_url as string) || "");
          setLdapBindDn((s.ldap_bind_dn as string) || "");
          setLdapUserSearchBase((s.ldap_user_search_base as string) || "");
          setLdapUserSearchFilter((s.ldap_user_search_filter as string) || "");
          setLdapStartTls(!!s.ldap_start_tls);
          setLdapUseLdaps(!!s.ldap_use_ldaps);
        }
        if (s.notifications_enabled !== undefined) {
          setNotifEnabled(!!s.notifications_enabled);
          setDiscordUrl((s.discord_webhook_url as string) || "");
          setGenericUrl((s.generic_webhook_url as string) || "");
          setNotifyOffline(!!s.notify_vm_offline);
          setNotifyRecovered(!!s.notify_vm_recovered);
          setNotifyTaskFailure(!!s.notify_task_failure);
        }
      })
      .catch((err: unknown) => {
        setExtendedError(err instanceof Error ? err.message : "request failed");
      });
  }, [isAdmin]);

  async function approveProposal() {
    if (!settings?.browser_engine_proposal_version) return;
    try {
      await approveEngine.mutateAsync({
        version: settings.browser_engine_proposal_version,
        sha256_amd64: settings.browser_engine_proposal_sha256_amd64 ?? "",
        sha256_arm64: settings.browser_engine_proposal_sha256_arm64 ?? "",
      });
      toast("ok", "browser engine approved");
    } catch (e: unknown) {
      toast("err", e instanceof Error ? e.message : "approval failed");
    }
  }

  async function dismissProposal() {
    if (!settings?.browser_engine_proposal_version) return;
    try {
      await dismissEngine.mutateAsync({
        version: settings.browser_engine_proposal_version,
        sha256_amd64: settings.browser_engine_proposal_sha256_amd64 ?? "",
        sha256_arm64: settings.browser_engine_proposal_sha256_arm64 ?? "",
      });
      toast("ok", "browser engine proposal dismissed");
    } catch (e: unknown) {
      toast("err", e instanceof Error ? e.message : "dismiss failed");
    }
  }

  async function save() {
    try {
      await update.mutateAsync({
        target_worker_version: version,
        target_release_repo: repo,
        allowed_release_domains: domains.split(",").map((d) => d.trim()).filter(Boolean),
        auto_update_enabled: autoUpdate,
        enrollment_base_url: enrollmentUrl,
        browser_engine_auto_update: engineAutoUpdate,
        browser_engine_check_time: engineCheckTime,
        oidc_enabled: oidcEnabled,
        oidc_provider_name: oidcProviderName,
        oidc_issuer: oidcIssuer,
        oidc_client_id: oidcClientId,
        oidc_client_secret: oidcClientSecret || undefined,
        oidc_redirect_url: oidcRedirectUrl,
        oidc_post_login_redirect: oidcPostLoginRedirect,
        ldap_enabled: ldapEnabled,
        ldap_server_url: ldapServerUrl,
        ldap_bind_dn: ldapBindDn,
        ldap_bind_password: ldapBindPassword || undefined,
        ldap_user_search_base: ldapUserSearchBase,
        ldap_user_search_filter: ldapUserSearchFilter,
        ldap_start_tls: ldapStartTls,
        ldap_use_ldaps: ldapUseLdaps,
        notifications_enabled: notifEnabled,
        discord_webhook_url: discordUrl,
        generic_webhook_url: genericUrl,
        notify_vm_offline: notifyOffline,
        notify_vm_recovered: notifyRecovered,
        notify_task_failure: notifyTaskFailure,
      } as Partial<Settings> & Record<string, unknown>);
      toast("ok", "settings saved");
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "save failed";
      toast("err", msg);
    }
  }

  return (
    <div style={{ maxWidth: 680 }}>
      <div className="eyebrow">control plane</div>
      <h1 className="display" style={{ fontSize: 28, letterSpacing: "0.08em", marginBottom: 20 }}>
        Settings
      </h1>

      {(settingsError || extendedError) && (
        <div role="alert" className="tiny" style={{ color: "var(--blood)", marginBottom: 16 }}>
          could not load settings —{" "}
          {settingsError instanceof Error
            ? settingsError.message
            : extendedError ?? "request failed"}
        </div>
      )}

      <div className="stack" style={{ gap: 24 }}>
        {/* Fleet */}
        <motion.div className="panel panel--bracket" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} style={{ padding: 24 }}>
          <SectionTitle>Fleet</SectionTitle>
          <div className="stack" style={{ gap: 18 }}>
            <Field label="Target worker version">
              <input className="field" value={version} onChange={(e) => setVersion(e.target.value)} disabled={!isAdmin} />
              <Hint>Workers below this version show as stale and can be updated.</Hint>
            </Field>
            <Field label="Release repository">
              <input className="field" value={repo} onChange={(e) => setRepo(e.target.value)} disabled={!isAdmin} />
            </Field>
            <Field label="Allowed release domains (SSRF allowlist)">
              <input className="field" value={domains} onChange={(e) => setDomains(e.target.value)} disabled={!isAdmin} />
              <Hint>Comma-separated hostnames or IPs.</Hint>
            </Field>
            <div>
              <label className="row" style={{ gap: 8, cursor: isAdmin ? "pointer" : "default" }}>
                <input
                  type="checkbox"
                  checked={autoUpdate}
                  onChange={(e) => setAutoUpdate(e.target.checked)}
                  disabled={!isAdmin}
                />
                <span style={{ fontSize: 13 }}>Auto-update workers</span>
              </label>
              <Hint>When on, the hub queues an update for any worker whose version differs from the target — no manual click needed.</Hint>
            </div>
            <Field label="Enrollment install URL">
              <input
                className="field"
                type="text"
                value={enrollmentUrl}
                onChange={(e) => setEnrollmentUrl(e.target.value)}
                disabled={!isAdmin}
                placeholder={window.location.origin}
                spellCheck={false}
                style={{ fontFamily: "var(--font-mono)", fontSize: 13 }}
              />
              <Hint>
                The address workers use to download the installer and enroll (shown in the
                "Add VM" modal). Set it to your VPN/LAN IP (e.g. https://10.x.x.x) so
                workers connect directly. Leave empty to use the dashboard origin.
              </Hint>
            </Field>
            {isAdmin && (
              <>
                <Field label="Browser engine version (pinned)">
                  <input
                    className="field"
                    value={settings?.browser_engine_version ?? ""}
                    disabled
                    readOnly
                    spellCheck={false}
                    style={{ fontFamily: "var(--font-mono)", fontSize: 13 }}
                  />
                  <Hint>
                    The Obscura release "Install browser engine" downloads on Linux workers.
                    Last check: {String(settings?.browser_engine_last_check_result ?? "never")}.
                  </Hint>
                  {settings?.browser_engine_sha256_amd64 && (
                    <div className="muted tiny" style={{ fontFamily: "var(--font-mono)", wordBreak: "break-all" }}>
                      amd64: {settings.browser_engine_sha256_amd64}
                    </div>
                  )}
                  {settings?.browser_engine_sha256_arm64 && (
                    <div className="muted tiny" style={{ fontFamily: "var(--font-mono)", wordBreak: "break-all" }}>
                      arm64: {settings.browser_engine_sha256_arm64}
                    </div>
                  )}
                </Field>
                {settings?.browser_engine_proposal_version && (
                  <div className="panel" style={{ padding: 16 }}>
                    <div className="lbl">Proposed engine (pending approval)</div>
                    <div style={{ fontFamily: "var(--font-mono)", fontSize: 13, margin: "6px 0" }}>
                      {settings.browser_engine_proposal_version}
                    </div>
                    <div className="muted tiny" style={{ fontFamily: "var(--font-mono)", wordBreak: "break-all" }}>
                      amd64:{" "}
                      <span style={{ fontFamily: "var(--font-mono)" }}>
                        {settings.browser_engine_proposal_sha256_amd64}
                      </span>
                    </div>
                    <div className="muted tiny" style={{ fontFamily: "var(--font-mono)", wordBreak: "break-all" }}>
                      arm64:{" "}
                      <span style={{ fontFamily: "var(--font-mono)" }}>
                        {settings.browser_engine_proposal_sha256_arm64}
                      </span>
                    </div>
                    {settings.browser_engine_proposal_digest_changed && (
                      <div
                        role="alert"
                        style={{ color: "var(--blood)", fontSize: 12, marginTop: 8 }}
                      >
                        Warning: digest changed for the pinned version. Review both SHA-256
                        fingerprints before approving.
                      </div>
                    )}
                    <div className="row" style={{ gap: 8, marginTop: 12 }}>
                      <button
                        className="btn btn--primary"
                        onClick={approveProposal}
                        disabled={approveEngine.isPending}
                        aria-busy={approveEngine.isPending}
                        aria-label="Approve"
                      >
                        {approveEngine.isPending ? <Spinner aria-hidden /> : "Approve"}
                      </button>
                      <button
                        className="btn"
                        onClick={dismissProposal}
                        disabled={dismissEngine.isPending}
                        aria-busy={dismissEngine.isPending}
                        aria-label="Dismiss"
                      >
                        {dismissEngine.isPending ? <Spinner aria-hidden /> : "Dismiss"}
                      </button>
                    </div>
                  </div>
                )}
                <div>
                  <label className="row" style={{ gap: 8, cursor: isAdmin ? "pointer" : "default" }}>
                    <input
                      type="checkbox"
                      checked={engineAutoUpdate}
                      onChange={(e) => setEngineAutoUpdate(e.target.checked)}
                      disabled={!isAdmin}
                    />
                    <span style={{ fontSize: 13 }}>Auto-update Obscura engine</span>
                  </label>
                  <Hint>
                    When on, the hub checks GitHub daily at the configured UTC time and
                    records a proposal for admin approval when a newer Obscura release ships.
                  </Hint>
                </div>
                <Field label="Daily check time (UTC, HH:MM)">
                  <input
                    className="field"
                    type="text"
                    value={engineCheckTime}
                    onChange={(e) => setEngineCheckTime(e.target.value)}
                    disabled={!isAdmin || !engineAutoUpdate}
                    placeholder="03:00"
                    spellCheck={false}
                    style={{ fontFamily: "var(--font-mono)", fontSize: 13, width: 120 }}
                  />
                </Field>
              </>
            )}
          </div>
        </motion.div>

        {/* SSO / OIDC */}
        <motion.div className="panel panel--bracket" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.05 }} style={{ padding: 24 }}>
          <div className="spread" style={{ marginBottom: 16 }}>
            <SectionTitle>SSO / OIDC</SectionTitle>
            {isAdmin && (
              <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                <input type="checkbox" checked={oidcEnabled} onChange={(e) => setOidcEnabled(e.target.checked)} />
                <span style={{ fontSize: 13 }}>Enabled</span>
              </label>
            )}
          </div>
          <div className="stack" style={{ gap: 18 }}>
            <Field label="Provider name (login button)">
              <input className="field" value={oidcProviderName} onChange={(e) => setOidcProviderName(e.target.value)} disabled={!isAdmin} placeholder="Authentik" />
              <Hint>Shown on the login page as “Continue with {oidcProviderName || "…"}”.</Hint>
            </Field>
            <Field label="Issuer URL">
              <input className="field" value={oidcIssuer} onChange={(e) => setOidcIssuer(e.target.value)} disabled={!isAdmin} placeholder="https://auth.example.com/application/o/huginn" />
              <Hint>Authentik or any OIDC-compliant provider.</Hint>
            </Field>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
              <Field label="Client ID">
                <input className="field" value={oidcClientId} onChange={(e) => setOidcClientId(e.target.value)} disabled={!isAdmin} />
              </Field>
              <Field label="Client secret">
                <input className="field" type="password" autoComplete="new-password" value={oidcClientSecret} onChange={(e) => setOidcClientSecret(e.target.value)} disabled={!isAdmin} placeholder="••••••••" />
              </Field>
            </div>
            <Field label="Redirect URL">
              <input className="field" value={oidcRedirectUrl} onChange={(e) => setOidcRedirectUrl(e.target.value)} disabled={!isAdmin} placeholder="https://hub.example.com/api/auth/oidc/callback" />
            </Field>
            <Field label="Post-login redirect (dashboard URL)">
              <input className="field" value={oidcPostLoginRedirect} onChange={(e) => setOidcPostLoginRedirect(e.target.value)} disabled={!isAdmin} placeholder="https://hub.example.com/login" />
              <Hint>After OIDC login, redirect browser here with token in fragment.</Hint>
            </Field>
          </div>
        </motion.div>

        {/* LDAP */}
        <motion.div className="panel panel--bracket" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.1 }} style={{ padding: 24 }}>
          <div className="spread" style={{ marginBottom: 16 }}>
            <SectionTitle>LDAP / LDAPS</SectionTitle>
            {isAdmin && (
              <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                <input type="checkbox" checked={ldapEnabled} onChange={(e) => setLdapEnabled(e.target.checked)} />
                <span style={{ fontSize: 13 }}>Enabled</span>
              </label>
            )}
          </div>
          <div className="stack" style={{ gap: 18 }}>
            <Field label="Server URL">
              <input className="field" value={ldapServerUrl} onChange={(e) => setLdapServerUrl(e.target.value)} disabled={!isAdmin} placeholder="ldap://ldap.example.com:389" />
            </Field>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
              <Field label="Bind DN">
                <input className="field" value={ldapBindDn} onChange={(e) => setLdapBindDn(e.target.value)} disabled={!isAdmin} placeholder="cn=admin,dc=example,dc=com" />
              </Field>
              <Field label="Bind password">
                <input className="field" type="password" autoComplete="new-password" value={ldapBindPassword} onChange={(e) => setLdapBindPassword(e.target.value)} disabled={!isAdmin} placeholder="••••••••" />
              </Field>
            </div>
            <Field label="User search base">
              <input className="field" value={ldapUserSearchBase} onChange={(e) => setLdapUserSearchBase(e.target.value)} disabled={!isAdmin} placeholder="ou=users,dc=example,dc=com" />
            </Field>
            <Field label="User search filter">
              <input className="field" value={ldapUserSearchFilter} onChange={(e) => setLdapUserSearchFilter(e.target.value)} disabled={!isAdmin} placeholder="(uid={username})" />
              <Hint>Use {"{username}"} as placeholder for the login username.</Hint>
            </Field>
            <div className="row" style={{ gap: 24 }}>
              {isAdmin && (
                <>
                  <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                    <input type="checkbox" checked={ldapStartTls} onChange={(e) => setLdapStartTls(e.target.checked)} />
                    <span style={{ fontSize: 13 }}>StartTLS</span>
                  </label>
                  <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                    <input type="checkbox" checked={ldapUseLdaps} onChange={(e) => setLdapUseLdaps(e.target.checked)} />
                    <span style={{ fontSize: 13 }}>LDAPS (SSL)</span>
                  </label>
                </>
              )}
            </div>
            <Hint>LDAPS uses port 636 with SSL. StartTLS upgrades a plain connection on port 389.</Hint>
          </div>
        </motion.div>

        {/* Notifications */}
        <motion.div className="panel panel--bracket" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.15 }} style={{ padding: 24 }}>
          <div className="spread" style={{ marginBottom: 16 }}>
            <SectionTitle>Notifications</SectionTitle>
            {isAdmin && (
              <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                <input type="checkbox" checked={notifEnabled} onChange={(e) => setNotifEnabled(e.target.checked)} />
                <span style={{ fontSize: 13 }}>Enabled</span>
              </label>
            )}
          </div>
          <div className="stack" style={{ gap: 18 }}>
            <Field label="Discord webhook URL">
              <input className="field" value={discordUrl} onChange={(e) => setDiscordUrl(e.target.value)} disabled={!isAdmin} placeholder="https://discord.com/api/webhooks/..." />
            </Field>
            <Field label="Generic webhook URL">
              <input className="field" value={genericUrl} onChange={(e) => setGenericUrl(e.target.value)} disabled={!isAdmin} placeholder="https://example.com/hook (Slack, n8n, custom)" />
              <Hint>Receives a JSON payload: {"{ event, message, vm, task, ts }"}.</Hint>
            </Field>
<label className="lbl">Events</label>
              <div className="stack" style={{ gap: 8, marginTop: 4 }}>
                <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                  <input type="checkbox" checked={notifyOffline} onChange={(e) => setNotifyOffline(e.target.checked)} disabled={!isAdmin} />
                  <span style={{ fontSize: 13 }}>VM went offline</span>
                </label>
                <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                  <input type="checkbox" checked={notifyRecovered} onChange={(e) => setNotifyRecovered(e.target.checked)} disabled={!isAdmin} />
                  <span style={{ fontSize: 13 }}>VM recovered</span>
                </label>
                <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                  <input type="checkbox" checked={notifyTaskFailure} onChange={(e) => setNotifyTaskFailure(e.target.checked)} disabled={!isAdmin} />
                  <span style={{ fontSize: 13 }}>Task failed</span>
                </label>
              </div>

          </div>
        </motion.div>

        {/* Save button */}
        {isAdmin ? (
          <div className="spread">
            <span className="muted tiny">updated {fmtTime(settings?.updated_at ?? null)}</span>
            <button
              className="btn btn--primary"
              onClick={save}
              disabled={update.isPending}
              aria-busy={update.isPending}
              aria-label="Save settings"
            >
              {update.isPending ? <Spinner aria-hidden /> : "Save settings"}
            </button>
          </div>
        ) : (
          <div className="muted tiny">Read-only — settings changes require an admin account.</div>
        )}
      </div>
    </div>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <div className="display" style={{ fontSize: 15, letterSpacing: "0.1em", marginBottom: 4 }}>
      {children}
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <label className="lbl">{label}</label>
      {children}
    </div>
  );
}

function Hint({ children }: { children: React.ReactNode }) {
  return <div className="muted tiny" style={{ marginTop: 5 }}>{children}</div>;
}
