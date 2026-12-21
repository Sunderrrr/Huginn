import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import QRCode from "qrcode";
import { api } from "../api/client";
import {
  useChangePassword,
  useDeletePasskey,
  useMe,
  usePasskeys,
  useRegenerateBackupCodes,
  useRegisterPasskey,
  useRenamePasskey,
  useTotpDisable,
  useTotpEnrollBegin,
  useTotpEnrollFinish,
  useUpdateProfile,
  type ReauthProof,
} from "../api/hooks";
import { Modal } from "../components/Dialog";
import { Spinner } from "../components/Spinner";
import { useToast } from "../components/Toast";
import { fmtTime } from "../lib/format";

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <motion.div
      className="panel panel--bracket"
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      style={{ padding: 24 }}
    >
      <div className="display" style={{ fontSize: 15, letterSpacing: "0.1em", marginBottom: 14 }}>
        {title}
      </div>
      {children}
    </motion.div>
  );
}

export function AccountPage() {
  const { data: me, error: meError } = useMe();
  const toast = useToast();

  // --- profile / password ---
  const updateProfile = useUpdateProfile();
  const changePw = useChangePassword();
  const [email, setEmail] = useState("");
  const [oldPw, setOldPw] = useState("");
  const [newPw, setNewPw] = useState("");

  // --- TOTP ---
  const enrollBegin = useTotpEnrollBegin();
  const enrollFinish = useTotpEnrollFinish();
  const disableTotp = useTotpDisable();
  const regen = useRegenerateBackupCodes();
  const [secret, setSecret] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [qr, setQr] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [disableCode, setDisableCode] = useState("");
  const [showDisable, setShowDisable] = useState(false);

  // --- recent-identity proof before enabling a factor ---
  const [reauthAction, setReauthAction] = useState<"totp" | "passkey" | null>(null);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthCode, setReauthCode] = useState("");
  const [totpProof, setTotpProof] = useState<ReauthProof>({});

  // --- passkeys ---
  const { data: passkeys, error: passkeysError } = usePasskeys();
  const registerPasskey = useRegisterPasskey();
  const renamePasskey = useRenamePasskey();
  const deletePasskey = useDeletePasskey();
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");

  useEffect(() => {
    if (secret) QRCode.toDataURL(secret.otpauth_uri, { margin: 1, width: 180 }).then(setQr);
  }, [secret]);

  useEffect(() => {
    if (me) setEmail(me.email ?? "");
  }, [me]);

  async function saveEmail(e: React.FormEvent) {
    e.preventDefault();
    if (updateProfile.isPending) return;
    try {
      await updateProfile.mutateAsync({ email: email.trim() || null });
      toast("ok", "email updated");
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "failed");
    }
  }

  async function doChangePw(e: React.FormEvent) {
    e.preventDefault();
    if (!me || changePw.isPending) return;
    try {
      await changePw.mutateAsync({ id: me.id, old_password: oldPw, new_password: newPw });
      toast("ok", "password changed");
      setOldPw("");
      setNewPw("");
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "failed");
    }
  }

  async function startTotp() {
    setReauthAction("totp");
    setReauthPassword("");
    setReauthCode("");
  }

  function closeReauth() {
    setReauthAction(null);
    setReauthPassword("");
    setReauthCode("");
  }

  function formProof(): ReauthProof {
    const proof: ReauthProof = {};
    if (reauthPassword) proof.password = reauthPassword;
    if (reauthCode) proof.code = reauthCode;
    return proof;
  }

  async function applyReauth(proof: ReauthProof) {
    if (enrollBegin.isPending || registerPasskey.isPending) return;
    try {
      if (reauthAction === "totp") {
        setSecret(await enrollBegin.mutateAsync());
        setTotpProof(proof);
      } else if (reauthAction === "passkey") {
        await registerPasskey.mutateAsync(proof);
        toast("ok", "passkey added — rename it below if you like");
      }
      closeReauth();
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "re-authentication failed");
    }
  }

  async function confirmReauth(e: React.FormEvent) {
    e.preventDefault();
    await applyReauth(formProof());
  }

  async function confirmReauthWithPasskey() {
    try {
      const { startAuthentication } = await import("@simplewebauthn/browser");
      const options = await api.post<Record<string, unknown>>(
        "/api/auth/mfa/webauthn/login/begin",
        {},
      );
      const assertion = await startAuthentication({ optionsJSON: options as never });
      await applyReauth({ reauth_credential: assertion });
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "passkey confirmation failed");
    }
  }

  async function confirmTotp(e: React.FormEvent) {
    e.preventDefault();
    if (enrollFinish.isPending) return;
    try {
      // `code` is the 6-digit activation code: it must win over any `code`
      // field carried by the re-authentication proof.
      const res = await enrollFinish.mutateAsync({ ...totpProof, code: totpCode });
      setBackupCodes(res.backup_codes);
      setSecret(null);
      setTotpCode("");
      setTotpProof({});
      toast("ok", "2FA enabled");
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "invalid code");
    }
  }

  async function doDisable(e: React.FormEvent) {
    e.preventDefault();
    if (disableTotp.isPending) return;
    try {
      await disableTotp.mutateAsync({ code: disableCode });
      setShowDisable(false);
      setDisableCode("");
      toast("ok", "2FA disabled");
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "re-authentication failed");
    }
  }

  async function addPasskey() {
    if (registerPasskey.isPending) return;
    setReauthAction("passkey");
    setReauthPassword("");
    setReauthCode("");
  }

  async function saveName(id: string) {
    const name = editName.trim();
    if (!name) return setEditingId(null);
    if (renamePasskey.isPending) return;
    try {
      await renamePasskey.mutateAsync({ id, name });
      setEditingId(null);
    } catch (err) {
      toast("err", err instanceof Error ? err.message : "rename failed");
    }
  }

  const totpEnabled = me?.totp_enabled;

  return (
    <div style={{ maxWidth: 680 }}>
      <div className="eyebrow">account</div>
      <h1 className="display" style={{ fontSize: 28, letterSpacing: "0.08em", marginBottom: 20 }}>
        Security
      </h1>

      {meError && (
        <div role="alert" className="tiny" style={{ color: "var(--blood)", marginBottom: 16 }}>
          could not load account —{" "}
          {meError instanceof Error ? meError.message : "request failed"}
        </div>
      )}

      <div className="stack" style={{ gap: 24 }}>
        {/* Profile */}
        <Section title="Profile">
          <form onSubmit={saveEmail} className="stack" style={{ gap: 14 }}>
            <div>
              <label className="lbl">Username</label>
              <input className="field" value={me?.username ?? ""} disabled />
            </div>
            <div>
              <label className="lbl">Email</label>
              <input
                className="field"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
              />
            </div>
            <button
              className="btn btn--primary"
              style={{ alignSelf: "flex-start" }}
              disabled={updateProfile.isPending || email === (me?.email ?? "")}
              aria-busy={updateProfile.isPending}
              aria-label="Save email"
            >
              {updateProfile.isPending ? <Spinner aria-hidden /> : "Save email"}
            </button>
          </form>
        </Section>

        {/* Password */}
        <Section title="Password">
          <form onSubmit={doChangePw} className="stack" style={{ gap: 14 }}>
            <div>
              <label className="lbl">Current password</label>
              <input className="field" type="password" value={oldPw} onChange={(e) => setOldPw(e.target.value)} />
            </div>
            <div>
              <label className="lbl">New password</label>
              <input className="field" type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} />
            </div>
            <button
              className="btn btn--primary"
              style={{ alignSelf: "flex-start" }}
              disabled={changePw.isPending || newPw.length < 12}
              aria-busy={changePw.isPending}
              aria-label="Change password"
            >
              {changePw.isPending ? <Spinner aria-hidden /> : "Change password"}
            </button>
          </form>
        </Section>

        {/* TOTP */}
        <Section title="Authenticator app (TOTP)">
          {totpEnabled ? (
            <div className="row" style={{ justifyContent: "space-between" }}>
              <span className="badge badge--active"><span className="dot" /> enabled</span>
              <div className="row" style={{ gap: 8 }}>
                <button className="btn btn--sm btn--ghost" onClick={() => setShowDisable(true)}>Disable</button>
              </div>
            </div>
          ) : secret ? (
            <form onSubmit={confirmTotp} className="stack" style={{ gap: 14 }}>
              {qr && <img src={qr} alt="TOTP QR" style={{ alignSelf: "center", borderRadius: 4, background: "#fff", padding: 6 }} />}
              <div className="muted tiny">Scan with your authenticator, or enter the key manually:</div>
              <div className="codeblock" style={{ userSelect: "all", fontSize: 12 }}>{secret.secret}</div>
              <div>
                <label className="lbl" htmlFor="totp-enroll-code">6-digit code</label>
                <input id="totp-enroll-code" className="field" value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="123456" inputMode="numeric" />
              </div>
              <div className="row" style={{ gap: 8 }}>
                <button
                  className="btn btn--primary"
                  disabled={enrollFinish.isPending || !totpCode}
                  aria-busy={enrollFinish.isPending}
                  aria-label="Enable"
                >
                  {enrollFinish.isPending ? <Spinner aria-hidden /> : "Enable"}
                </button>
                <button type="button" className="btn btn--ghost" onClick={() => setSecret(null)}>Cancel</button>
              </div>
            </form>
          ) : (
            <div className="row" style={{ justifyContent: "space-between" }}>
              <span className="muted tiny">Not configured.</span>
              <button
                className="btn btn--sm btn--primary"
                onClick={startTotp}
                disabled={enrollBegin.isPending}
                aria-busy={enrollBegin.isPending}
                aria-label="Enable"
              >
                {enrollBegin.isPending ? <Spinner aria-hidden /> : "Enable"}
              </button>
            </div>
          )}
        </Section>

        {/* Passkeys */}
        <Section title="Passkeys">
          <div className="stack" style={{ gap: 10 }}>
            {passkeysError && (
              <div role="alert" className="tiny" style={{ color: "var(--blood)" }}>
                could not load passkeys —{" "}
                {passkeysError instanceof Error ? passkeysError.message : "request failed"}
              </div>
            )}
            {(passkeys?.length ?? 0) === 0 && <div className="muted tiny">No passkeys registered.</div>}
            {passkeys?.map((p) => (
              <div key={p.id} className="spread">
                <div className="grow" style={{ minWidth: 0 }}>
                  {editingId === p.id ? (
                    <form
                      onSubmit={(e) => { e.preventDefault(); saveName(p.id); }}
                      className="row"
                      style={{ gap: 6 }}
                    >
                      <input
                        className="field"
                        style={{ height: 30, padding: "4px 8px" }}
                        autoFocus
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                      />
                      <button
                        className="btn btn--sm btn--primary"
                        type="submit"
                        disabled={renamePasskey.isPending}
                        aria-busy={renamePasskey.isPending}
                        aria-label="Save"
                      >
                        {renamePasskey.isPending ? <Spinner aria-hidden /> : "Save"}
                      </button>
                      <button className="btn btn--sm btn--ghost" type="button" onClick={() => setEditingId(null)}>Cancel</button>
                    </form>
                  ) : (
                    <>
                      <div className="row" style={{ gap: 8 }}>
                        <span style={{ fontSize: 13 }}>{p.name}</span>
                        <button
                          className="btn btn--sm btn--ghost"
                          style={{ padding: "2px 8px" }}
                          onClick={() => { setEditingId(p.id); setEditName(p.name); }}
                        >
                          Rename
                        </button>
                      </div>
                      <div className="muted tiny">added {fmtTime(p.created_at)} · last used {fmtTime(p.last_used_at)}</div>
                    </>
                  )}
                </div>
                <button
                  className="btn btn--sm btn--danger"
                  disabled={deletePasskey.isPending}
                  aria-busy={deletePasskey.isPending && deletePasskey.variables === p.id}
                  aria-label="Remove"
                  onClick={async () => {
                    if (deletePasskey.isPending) return;
                    try {
                      await deletePasskey.mutateAsync(p.id);
                      toast("ok", "passkey removed");
                    } catch (err) {
                      toast("err", err instanceof Error ? err.message : "failed");
                    }
                  }}
                >
                  {deletePasskey.isPending && deletePasskey.variables === p.id ? (
                    <Spinner aria-hidden />
                  ) : (
                    "Remove"
                  )}
                </button>
              </div>
            ))}
            <button
              className="btn btn--sm"
              style={{ alignSelf: "flex-start", marginTop: 4 }}
              onClick={addPasskey}
              disabled={registerPasskey.isPending}
              aria-busy={registerPasskey.isPending}
              aria-label="Add passkey"
            >
              {registerPasskey.isPending ? <Spinner aria-hidden /> : "Add passkey"}
            </button>
            <div className="muted tiny" style={{ lineHeight: 1.6 }}>
              Passkeys require reaching the dashboard over its configured domain (not a bare IP).
            </div>
          </div>
        </Section>
      </div>

      {/* Recent-identity proof before installing a new factor */}
      <Modal
        open={reauthAction !== null}
        onClose={closeReauth}
        title="Confirm your identity"
        width={420}
      >
        <form onSubmit={confirmReauth} className="stack" style={{ gap: 14 }}>
          <p className="muted tiny">
            Adding a factor needs a recent proof of identity: your password, a current
            authenticator code, or an existing passkey.
          </p>
          <div>
            <label className="lbl" htmlFor="reauth-password">Account password</label>
            <input
              id="reauth-password"
              className="field"
              type="password"
              autoComplete="current-password"
              placeholder="Enter your password"
              value={reauthPassword}
              onChange={(e) => setReauthPassword(e.target.value)}
              autoFocus
            />
          </div>
          <div>
            <label className="lbl" htmlFor="reauth-code">Current authenticator code</label>
            <input
              id="reauth-code"
              className="field"
              placeholder="123456"
              inputMode="numeric"
              value={reauthCode}
              onChange={(e) => setReauthCode(e.target.value)}
            />
          </div>
          <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
            <button type="button" className="btn btn--ghost" onClick={closeReauth}>
              Cancel
            </button>
            <button
              className="btn btn--primary"
              disabled={enrollBegin.isPending || registerPasskey.isPending}
            >
              {enrollBegin.isPending || registerPasskey.isPending ? (
                <span className="spin" />
              ) : (
                "Confirm"
              )}
            </button>
          </div>
          <button
            type="button"
            className="btn btn--ghost btn--sm"
            disabled={enrollBegin.isPending || registerPasskey.isPending}
            onClick={confirmReauthWithPasskey}
          >
            Use an existing passkey
          </button>
        </form>
      </Modal>

      {/* Backup codes shown once */}
      <Modal open={!!backupCodes} onClose={() => setBackupCodes(null)} title="Backup codes" width={420}>
        {backupCodes && (
          <div>
            <p className="muted tiny" style={{ marginBottom: 12 }}>
              Save these now — each works once if you lose your authenticator. They won't be shown again.
            </p>
            <div className="codeblock" style={{ userSelect: "all", lineHeight: 1.8 }}>
              {backupCodes.join("\n")}
            </div>
            <div className="row" style={{ justifyContent: "flex-end", marginTop: 16, gap: 8 }}>
              <button className="btn btn--sm" onClick={() => { navigator.clipboard?.writeText(backupCodes.join("\n")); toast("ok", "copied"); }}>Copy</button>
              <button className="btn btn--sm btn--primary" onClick={() => setBackupCodes(null)}>Done</button>
            </div>
          </div>
        )}
      </Modal>

      {/* Disable TOTP (re-auth) */}
      <Modal open={showDisable} onClose={() => setShowDisable(false)} title="Disable 2FA" width={420}>
        <form onSubmit={doDisable} className="stack" style={{ gap: 14 }}>
          <p className="muted tiny">Enter a current authenticator code to confirm.</p>
          <input className="field" value={disableCode} onChange={(e) => setDisableCode(e.target.value)} placeholder="123456" inputMode="numeric" />
          <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
            <button type="button" autoFocus className="btn btn--ghost" onClick={() => setShowDisable(false)}>Cancel</button>
            <button
              className="btn btn--danger"
              disabled={disableTotp.isPending || !disableCode}
              aria-busy={disableTotp.isPending}
              aria-label="Disable 2FA"
            >
              {disableTotp.isPending ? <Spinner aria-hidden /> : "Disable 2FA"}
            </button>
          </div>
          <button
            type="button"
            className="btn btn--ghost btn--sm"
            disabled={regen.isPending || !disableCode}
            aria-busy={regen.isPending}
            aria-label="…or regenerate backup codes instead"
            onClick={async () => {
              if (regen.isPending) return;
              try {
                const res = await regen.mutateAsync({ code: disableCode });
                setBackupCodes(res.backup_codes);
                setShowDisable(false);
                setDisableCode("");
              } catch (err) {
                toast("err", err instanceof Error ? err.message : "invalid code");
              }
            }}
          >
            {regen.isPending ? <Spinner aria-hidden /> : "…or regenerate backup codes instead"}
          </button>
        </form>
      </Modal>
    </div>
  );
}
