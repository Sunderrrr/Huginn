import { motion } from "framer-motion";
import { useState } from "react";
import { api } from "../api/client";
import { useAudit } from "../api/hooks";
import type { AuditVerifyResult } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { useToast } from "../components/Toast";
import { Spinner } from "../components/Spinner";
import { fmtTime } from "../lib/format";

const EVENT_TYPE_GROUPS: { label: string; types: string[] }[] = [
  {
    label: "Authentication",
    types: [
      "login",
      "login_failed",
      "login_password_ok_mfa_pending",
      "login_password_ok_passkey_pending",
      "login_password_ok_mfa_setup_required",
      "logout",
      "mfa_verify_success",
      "mfa_verify_failed",
      "webauthn_login",
      "webauthn_login_failed",
      "profile_updated",
    ],
  },
  {
    label: "MFA & credentials",
    types: [
      "totp_enroll_begin",
      "totp_enroll_complete",
      "totp_disabled",
      "passkey_added",
      "passkey_removed",
      "backup_codes_regenerated",
    ],
  },
  {
    label: "Users",
    types: [
      "user_created",
      "user_updated",
      "user_deactivated",
      "password_changed",
      "admin_mfa_reset",
      "user_vm_access_changed",
    ],
  },
  {
    label: "Fleet",
    types: [
      "worker_enrolled",
      "enroll",
      "approve",
      "revoke",
      "vm_deleted",
      "vm_tags_set",
      "toggle_unrestricted",
      "toggle_browser",
    ],
  },
  {
    label: "Execution",
    types: [
      "execute_action",
      "execute_command",
      "scheduled_action",
      "scheduled_command",
      "trigger_update",
      "task_cancelled",
    ],
  },
  {
    label: "Browser",
    types: [
      "browser_task",
      "browser_install_task",
      "browser_engine_approved",
      "browser_engine_dismissed",
    ],
  },
  {
    label: "Access & configuration",
    types: [
      "token_create",
      "token_revoke",
      "mcp_token_created",
      "mcp_token_updated",
      "mcp_token_profile",
      "mcp_token_revoked",
      "settings_update",
      "tag_create",
      "tag_update",
      "tag_delete",
      "schedule_create",
      "schedule_update",
      "schedule_delete",
      "custom_action_created",
      "custom_action_updated",
      "custom_action_deleted",
    ],
  },
  {
    label: "Backups",
    types: ["backup_created", "backup_deleted"],
  },
];

const ACTOR_COLOR: Record<string, string> = {
  user: "var(--steel)",
  agent: "var(--ember-soft)",
  system: "var(--dim)",
};

export function AuditPage() {
  const { user } = useAuth();
  const [eventType, setEventType] = useState("");
  const [verifying, setVerifying] = useState(false);
  const { data: audit, isLoading, error } = useAudit({
    event_type: eventType || undefined,
    limit: 200,
  });
  const toast = useToast();
  const [verification, setVerification] = useState<AuditVerifyResult | null>(null);
  const [verifiedAt, setVerifiedAt] = useState<string | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  async function verify() {
    if (verifying) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await api.get<AuditVerifyResult>("/api/audit/verify");
      setVerification(res);
      setVerifiedAt(new Date().toISOString());
      if (res.intact) {
        toast("ok", "audit verified ✓");
      } else {
        const at = res.at_id != null ? ` at id ${res.at_id}` : "";
        toast("err", `CHAIN TAMPER DETECTED${at} · see integrity panel`);
      }
    } catch (e: unknown) {
      setVerification(null);
      setVerifiedAt(new Date().toISOString());
      setVerifyError("verification failed");
      toast("err", e instanceof Error ? e.message : "verification failed");
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div>
      <div className="spread" style={{ marginBottom: 20, flexWrap: "wrap", gap: 12 }}>
        <div>
          <div className="eyebrow">immutable ledger</div>
          <h1 className="display" style={{ fontSize: 28, letterSpacing: "0.08em" }}>
            Audit Log
          </h1>
        </div>
        <div className="row" style={{ gap: 10 }}>
          <select className="field" style={{ width: 200 }} value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="">all events</option>
            {EVENT_TYPE_GROUPS.map((group) => (
              <optgroup key={group.label} label={group.label}>
                {group.types.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
          {user?.role === "admin" && (
            <button
              className="btn"
              onClick={verify}
              disabled={verifying}
              aria-busy={verifying}
              aria-label="✓ Verify chain"
            >
              {verifying ? <Spinner aria-hidden /> : "✓ Verify chain"}
            </button>
          )}
        </div>
      </div>

      {error && (
        <div role="alert" className="tiny" style={{ color: "var(--blood)", marginBottom: 16 }}>
          could not load audit log —{" "}
          {error instanceof Error ? error.message : "request failed"}
        </div>
      )}
      <div className="panel" style={{ padding: 16, marginBottom: 16 }}>
        <div className="spread" style={{ marginBottom: 8 }}>
          <div className="eyebrow">chain integrity</div>
          {verifiedAt && <span className="muted tiny">checked {fmtTime(verifiedAt)}</span>}
        </div>
        {verifyError && (
          <div role="alert" style={{ color: "var(--blood)" }} className="tiny">
            {verifyError}
          </div>
        )}
        {!verification && !verifyError && (
          <div className="muted tiny">not verified yet</div>
        )}
        {verification && (
          <div className="stack" style={{ gap: 4 }}>
            <div
              style={{
                color: verification.intact ? "var(--signal)" : "var(--blood)",
                fontFamily: "var(--font-display)",
              }}
            >
              {verification.intact ? "chain intact" : "chain broken"}
            </div>
            <div className="muted tiny">rows: {verification.rows}</div>
            <div className="muted tiny">legacy rows: {verification.legacy_rows}</div>
            <div className="muted tiny">last id: {verification.last_id}</div>
            <div className="muted tiny">head: {verification.head_hash.slice(0, 12)}</div>
            {!verification.intact && (
              <div className="tiny" style={{ color: "var(--blood)" }}>
                reason: {verification.reason ?? "unknown"}
                {verification.at_id != null ? ` · at id: ${verification.at_id}` : ""}
              </div>
            )}
          </div>
        )}
      </div>

      <motion.div className="panel panel--bracket" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} style={{ overflow: "hidden" }}>
        <table className="tbl">
          <thead>
            <tr>
              <th style={{ width: 60 }}>#</th>
              <th>Time</th>
              <th>Actor</th>
              <th>Event</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {audit?.map((e) => (
              <tr key={e.id} style={{ cursor: "default" }}>
                <td className="muted tiny">{e.id}</td>
                <td className="muted tiny">{fmtTime(e.ts)}</td>
                <td>
                  <span style={{ color: ACTOR_COLOR[e.actor_type] ?? "var(--dim)" }}>{e.actor_type}</span>
                  <span className="muted tiny"> · {e.actor_label ?? e.actor_id.slice(0, 14)}</span>
                </td>
                <td>
                  <span style={{ color: "var(--ember-soft)", letterSpacing: "0.04em" }}>{e.event_type}</span>
                </td>
                <td className="muted tiny">
                  {e.action_name && <span>{e.action_name} </span>}
                  {e.command && <span>· {e.command} </span>}
                  {e.result_status && <span>· {e.result_status}</span>}
                  {e.source_ip && <span className="muted"> · {e.source_ip}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {isLoading && (
          <div style={{ padding: 36, textAlign: "center" }}>
            <Spinner />
          </div>
        )}
      </motion.div>
    </div>
  );
}
