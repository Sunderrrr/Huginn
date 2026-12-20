import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../api/client";
import type { User, VM } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { VMDetailPage } from "./VMDetailPage";

const VM_ID = "11111111-1111-1111-1111-111111111111";
const SHA_ABC =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

const ADMIN: User = {
  id: "u1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [VM_ID],
};

function vm(os: string | null = "linux"): VM {
  return {
    id: VM_ID,
    name: "vm-1",
    hostname: "h",
    ip_address: "1.2.3.4",
    arch: "amd64",
    os,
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
}

interface StubOptions {
  scriptHtml?: boolean;
  scriptStatus?: number;
  os?: string | null;
}

function stubApi(options: StubOptions = {}) {
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      const json = (data: unknown) =>
        Promise.resolve(
          new Response(JSON.stringify(data), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      if (url.includes("/api/auth/me")) return json(ADMIN);
      if (url.includes(`/api/vms/${VM_ID}`)) return json(vm(options.os));
      if (url.includes("/api/settings")) return json({});
      if (url.includes("/api/audit")) return json([]);
      if (url.includes("/api/tags")) return json([]);
      if (url.includes("/api/actions")) return json([]);
      if (url === "/uninstall.sh" || url === "/uninstall.ps1") {
        if (options.scriptStatus && options.scriptStatus !== 200) {
          return Promise.resolve(
            new Response("boom", { status: options.scriptStatus }),
          );
        }
        if (options.scriptHtml) {
          return Promise.resolve(
            new Response("<!doctype html><html><body>app</body></html>", {
              status: 200,
              headers: { "Content-Type": "text/html" },
            }),
          );
        }
        return Promise.resolve(
          new Response("abc", {
            status: 200,
            headers: { "Content-Type": "text/x-shellscript" },
          }),
        );
      }
      if (url === "/caddy-root.crt") {
        return Promise.resolve(new Response("not found", { status: 404 }));
      }
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[`/fleet/${VM_ID}`]}>
        <AuthProvider>
          <ToastProvider>
            <Routes>
              <Route path="/fleet/:id" element={<VMDetailPage />} />
            </Routes>
          </ToastProvider>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("VMDetailPage uninstall command", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("shows the verified uninstall command with the script fingerprint", async () => {
    stubApi();
    renderPage();

    expect(
      await screen.findByText("Uninstall worker from a machine (one-liner)"),
    ).toBeInTheDocument();
    expect(await screen.findByText(/sha256sum -c -/)).toBeInTheDocument();
    expect(screen.getByText(new RegExp(SHA_ABC))).toBeInTheDocument();
    expect(screen.getByText(/uninstall\.sh/)).toBeInTheDocument();
    expect(screen.queryByText(/curl -fsSL .*\| bash/)).toBeNull();
  });

  it("shows an error and no command when the uninstaller is an HTML page", async () => {
    stubApi({ scriptHtml: true });
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent(/HTML|verified/i);
    expect(screen.queryByText(/uninstall\.sh/)).toBeNull();
    expect(screen.queryByText(/curl -fsSLk/)).toBeNull();
  });

  it("shows an error and no command when the uninstaller returns 500", async () => {
    stubApi({ scriptStatus: 500 });
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent(/500/);
    expect(screen.queryByText(/uninstall\.sh/)).toBeNull();
  });
});
