import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, getToken, setToken } from "./client";

describe("token storage", () => {
  beforeEach(() => {
    setToken(null);
  });

  it("persists and clears the token in sessionStorage (never localStorage)", () => {
    setToken("abc.def.ghi");
    expect(getToken()).toBe("abc.def.ghi");
    expect(sessionStorage.getItem("huginn.token")).toBe("abc.def.ghi");
    // The token must not outlive the tab: localStorage is off-limits.
    expect(localStorage.getItem("huginn.token")).toBeNull();
    setToken(null);
    expect(getToken()).toBeNull();
    expect(sessionStorage.getItem("huginn.token")).toBeNull();
  });
});

describe("OIDC login callback", () => {
  beforeEach(() => {
    sessionStorage.clear();
    window.history.replaceState(null, "", "/login");
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, "", "/");
  });

  it("ignores an access_token carried in the URL fragment", async () => {
    window.history.replaceState(null, "", "/login#access_token=attacker-token");
    vi.resetModules();
    const mod = await import("./client");
    expect(mod.getToken()).toBeNull();
    expect(sessionStorage.getItem("huginn.token")).toBeNull();
  });

  it("removes the one-time code from the URL before exchanging it", async () => {
    window.history.replaceState(null, "", "/login?code=one-time-code&keep=me");
    let searchDuringFirstCall = "";
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      void init;
      if (searchDuringFirstCall === "") searchDuringFirstCall = window.location.search;
      const url = String(input);
      if (url.includes("/api/auth/oidc/exchange")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ access_token: "fresh-token", token_type: "bearer", expires_in: 3600 }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("", { status: 404 }));
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.resetModules();
    const mod = await import("./client");

    await vi.waitFor(() => expect(mod.getToken()).toBe("fresh-token"));
    expect(searchDuringFirstCall).not.toContain("code=");
    expect(window.location.search).toBe("?keep=me");
    const exchangeCall = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/auth/oidc/exchange"),
    );
    expect(exchangeCall).toBeDefined();
    const init = exchangeCall?.[1];
    if (!init) throw new Error("exchange request init missing");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    const body = JSON.parse(String(init.body)) as { code: string };
    expect(body.code).toBe("one-time-code");
  });
});

describe("request error handling", () => {
  beforeEach(() => setToken(null));

  it("throws ApiError with the hub detail on non-2xx", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "operator privileges required" }), {
          status: 403,
        }),
      ),
    );
    await expect(api.get("/api/vms")).rejects.toMatchObject({
      status: 403,
      message: "operator privileges required",
    });
    vi.unstubAllGlobals();
  });

  it("clears the token on 401", async () => {
    setToken("stale");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("", { status: 401 })));
    await expect(api.get("/api/auth/me")).rejects.toBeInstanceOf(ApiError);
    expect(getToken()).toBeNull();
    vi.unstubAllGlobals();
  });

  it("does not clear a newer token when an older request gets 401", async () => {
    setToken("old-token");
    let resolveFetch!: (response: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            resolveFetch = resolve;
          }),
      ),
    );
    const pending = api.get("/api/vms");
    setToken("new-token");
    resolveFetch(new Response("", { status: 401 }));
    await expect(pending).rejects.toBeInstanceOf(ApiError);
    expect(getToken()).toBe("new-token");
    vi.unstubAllGlobals();
  });

  it("attaches the bearer token when set", async () => {
    setToken("tok123");
    const fetchMock = vi.fn().mockResolvedValue(new Response("[]", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await api.get("/api/vms");
    const headers = fetchMock.mock.calls[0][1].headers as Record<string, string>;
    expect(headers["Authorization"]).toBe("Bearer tok123");
    vi.unstubAllGlobals();
  });
});
