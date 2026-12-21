import { afterEach, describe, expect, it, vi } from "vitest";

describe("OIDC token capture", () => {
  afterEach(() => {
    window.history.replaceState(null, "", "/");
    vi.resetModules();
  });

  it("clears the expired-session marker when a fresh SSO token arrives", async () => {
    sessionStorage.setItem("huginn.sessionExpired", "1");
    window.history.replaceState(null, "", "/#access_token=fresh-sso-token");

    const client = await import("./client");

    expect(client.getToken()).toBe("fresh-sso-token");
    expect(client.hasSessionExpired()).toBe(false);
    expect(sessionStorage.getItem("huginn.sessionExpired")).toBeNull();
  });
});
