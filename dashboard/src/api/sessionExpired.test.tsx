import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { getToken, setToken } from "./client";

const USER = {
  id: "u1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [],
};

const VM = {
  id: "11111111-1111-1111-1111-111111111111",
  name: "vm-1",
  hostname: "h",
  ip_address: "1.2.3.4",
  arch: "amd64",
  os: "linux",
  state: "active",
  exec_mode: "whitelist",
  worker_version: "1.0.0",
  last_heartbeat_at: null,
  enrolled_at: null,
  approved_at: null,
  created_at: "2026-01-01T00:00:00Z",
  tags: [],
  browser_enabled: false,
  browser_engine_version: null,
  browser_engine_reported_at: null,
};

function LocationDisplay() {
  const location = useLocation();
  return <div data-testid="location">{location.pathname}</div>;
}

function json(data: unknown, status = 200): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(data), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

describe("session expiry after a 401", () => {
  beforeEach(() => setToken("current-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("clears the cache, returns to login and shows a session expired message", async () => {
    let vmsAuthorized = true;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url.includes("/api/events")) return new Promise<Response>(() => {});
        if (url.includes("/api/auth/config")) {
          return json({
            oidc_enabled: false,
            oidc_provider_name: "SSO",
            password_login_enabled: true,
            webauthn_enabled: false,
          });
        }
        if (url.includes("/api/auth/me")) {
          return getToken() ? json(USER) : json({ detail: "session expired" }, 401);
        }
        if (url.includes("/api/vms") && method === "GET") {
          return vmsAuthorized ? json([VM]) : json({ detail: "token expired" }, 401);
        }
        if (url.includes("/api/settings")) return json({});
        if (url.includes("/api/audit")) return json([]);
        if (url.includes("/api/tags")) return json([]);
        if (url.includes("/api/enrollment-tokens")) return json([]);
        return Promise.resolve(new Response("", { status: 404 }));
      }),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/fleet"]}>
          <AuthProvider>
            <ToastProvider>
              <App />
              <LocationDisplay />
            </ToastProvider>
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText("vm-1", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(qc.getQueryData(["vms"])).toBeTruthy();

    vmsAuthorized = false;
    await act(async () => {
      try {
        await qc.refetchQueries({ queryKey: ["vms"] });
      } catch {
        /* expected 401 */
      }
    });

    await waitFor(() =>
      expect(screen.getByTestId("location")).toHaveTextContent("/login"),
    );
    expect(await screen.findByText(/session expired/i)).toBeInTheDocument();
    expect(getToken()).toBeNull();
    expect(qc.getQueryData(["vms"])).toBeUndefined();
  });
});
