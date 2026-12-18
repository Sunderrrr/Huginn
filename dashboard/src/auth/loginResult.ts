import type { LoginChallenge } from "../api/types";

export type LoginKind = "ok" | "mfa" | "mfa_setup" | "passkey";

/** What the password login answer asks the client to do next. */
export function loginKind(res: Partial<LoginChallenge>): LoginKind {
  if (res.mfa_setup_required) return "mfa_setup";
  if (res.mfa_required) {
    // The hub answers `methods: ["passkey"]` (no challenge token) when the
    // account has a passkey: the passkey ceremony issues the token (audit C5).
    return res.methods?.length === 1 && res.methods[0] === "passkey" ? "passkey" : "mfa";
  }
  return "ok";
}
