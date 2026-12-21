import { afterEach, describe, expect, it, vi } from "vitest";

describe("OIDC token capture", () => {
  afterEach(() => {
    window.history.replaceState(null, "", "/");
    sessionStorage.clear();
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it("exchanges the one-time code, clears the expired-session marker and strips the code from the URL", async () => {
    sessionStorage.setItem("huginn.sessionExpired", "1");
    window.history.replaceState(null, "", "/?code=un-code");

    let exchangeBody: unknown;
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/api/auth/oidc/exchange") && method === "POST") {
        exchangeBody = init?.body ? JSON.parse(String(init.body)) : undefined;
        return Promise.resolve(
          new Response(JSON.stringify({ access_token: "fresh-sso-token" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("", { status: 404 }));
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = await import("./client");

    await vi.waitFor(() => expect(client.getToken()).toBe("fresh-sso-token"));
    expect(exchangeBody).toEqual({ code: "un-code" });
    expect(client.hasSessionExpired()).toBe(false);
    expect(sessionStorage.getItem("huginn.sessionExpired")).toBeNull();
    expect(new URL(window.location.href).searchParams.get("code")).toBeNull();
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/auth/oidc/exchange"),
      expect.objectContaining({ method: "POST" }),
    );
  });
});
