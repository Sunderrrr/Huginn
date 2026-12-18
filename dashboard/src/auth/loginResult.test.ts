import { describe, expect, it } from "vitest";
import { loginKind } from "./loginResult";

describe("loginKind", () => {
  it("asks for the passkey when the hub requires it after the password (audit C5)", () => {
    expect(loginKind({ mfa_required: true, challenge_token: null, methods: ["passkey"] })).toBe(
      "passkey",
    );
  });

  it("keeps the TOTP challenge", () => {
    expect(
      loginKind({ mfa_required: true, challenge_token: "t", methods: ["totp", "backup"] }),
    ).toBe("mfa");
  });

  it("keeps the factor setup step", () => {
    expect(
      loginKind({ mfa_setup_required: true, challenge_token: "t", methods: ["totp", "webauthn"] }),
    ).toBe("mfa_setup");
  });

  it("treats a plain token response as a finished login", () => {
    expect(loginKind({})).toBe("ok");
  });
});
