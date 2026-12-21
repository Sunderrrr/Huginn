import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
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

const OPERATOR: User = {
  id: "u2",
  username: "operator",
  email: null,
  role: "operator",
  is_active: true,
  vm_ids: [VM_ID],
};

const READONLY: User = {
  id: "u3",
  username: "viewer",
  email: null,
  role: "readonly",
  is_active: true,
  vm_ids: [VM_ID],
};

function vm(os: string | null = "linux", overrides: Partial<VM> = {}): VM {
  return {
    id: VM_ID,
    name: "vm-1",
    hostname: "h",
    ip_address: "1.2.3.4",
    arch: "amd64",
    os,
    state: "active",
    exec_mode: "whitelist",
    max_exec_mode: null,
    worker_version: "1.0.0",
    last_heartbeat_at: null,
    enrolled_at: null,
    approved_at: null,
    created_at: "2026-01-01T00:00:00Z",
    tags: [],
    browser_enabled: false,
    browser_engine_version: null,
    browser_engine_reported_at: null,
    ...overrides,
  };
}

interface StubOptions {
  scriptHtml?: boolean;
  scriptStatus?: number;
  os?: string | null;
  vmOverrides?: Partial<VM>;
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
      if (url.includes(`/api/vms/${VM_ID}`))
        return json(vm(options.os, options.vmOverrides));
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
  const result = render(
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
  return { ...result, qc };
}

interface DetailStubOptions {
  currentVm?: VM;
  user?: User;
  vmError?: { status: number; detail: string };
  execModeError?: { status: number; detail: string };
  revokeError?: { status: number; detail: string };
  auditError?: { status: number; detail: string };
  tagsError?: { status: number; detail: string };
}

function stubDetail(options: DetailStubOptions = {}) {
  const calls: { method: string; url: string; body?: unknown }[] = [];
  const state: {
    vm: VM;
    vmError?: { status: number; detail: string };
  } = { vm: options.currentVm ?? vm("linux"), vmError: options.vmError };
  const json = (data: unknown, status = 200) =>
    Promise.resolve(
      new Response(JSON.stringify(data), {
        status,
        headers: { "Content-Type": "application/json" },
      }),
    );
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, url, body });
      if (url.includes("/api/auth/me")) return json(options.user ?? ADMIN);
      if (url.includes("/api/settings")) return json({});
      if (url.includes("/api/audit")) {
        if (options.auditError) {
          return json({ detail: options.auditError.detail }, options.auditError.status);
        }
        return json([]);
      }
      if (url.includes("/api/tags")) {
        if (options.tagsError) {
          return json({ detail: options.tagsError.detail }, options.tagsError.status);
        }
        return json([]);
      }
      if (url.includes("/api/actions")) return json([]);
      if (url.includes(`/api/vms/${VM_ID}/exec-mode`)) {
        if (options.execModeError) {
          return json({ detail: options.execModeError.detail }, options.execModeError.status);
        }
        state.vm = { ...state.vm, exec_mode: body.exec_mode };
        return json(state.vm);
      }
      if (url.includes(`/api/vms/${VM_ID}/revoke`)) {
        if (options.revokeError) {
          return json({ detail: options.revokeError.detail }, options.revokeError.status);
        }
        state.vm = { ...state.vm, state: "revoked" };
        return json(state.vm);
      }
      if (url.includes(`/api/vms/${VM_ID}`)) {
        if (state.vmError) {
          return json({ detail: state.vmError.detail }, state.vmError.status);
        }
        return json(state.vm);
      }
      if (url === "/uninstall.sh" || url === "/uninstall.ps1") {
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
  return { calls, state };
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

  it("shows the requested mode, the local limit and the effective mode", async () => {
    stubApi({
      vmOverrides: { exec_mode: "unrestricted", max_exec_mode: "custom" },
    });
    renderPage();

    await screen.findByText(/requested mode/i);
    expect(
      screen.getByText(/^requested mode$/i).parentElement,
    ).toHaveTextContent(/unrestricted/);
    expect(screen.getByText(/^local limit$/i).parentElement).toHaveTextContent(
      /custom/,
    );
    expect(
      screen.getByText(/^effective mode$/i).parentElement,
    ).toHaveTextContent(/custom/);
  });

  it("shows not reported for the local limit of an old worker", async () => {
    stubApi({
      vmOverrides: { exec_mode: "unrestricted", max_exec_mode: null },
    });
    renderPage();

    await screen.findByText(/requested mode/i);
    expect(screen.getByText(/^local limit$/i).parentElement).toHaveTextContent(
      /not reported/i,
    );
    expect(
      screen.getByText(/^effective mode$/i).parentElement,
    ).toHaveTextContent(/unrestricted/);
  });
});

describe("VMDetailPage states and actions", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("shows a message and a back link when the VM cannot be loaded", async () => {
    stubDetail({ vmError: { status: 404, detail: "vm not found" } });
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent(/vm not found/i);
    expect(screen.getByRole("link", { name: /back to fleet/i })).toHaveAttribute("href", "/fleet");
  });

  it("keeps the page with a refresh warning when a refresh fails with 500", async () => {
    const stub = stubDetail();
    const { qc } = renderPage();

    await screen.findByText("vm-1");
    stub.state.vmError = { status: 500, detail: "database down" };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["vm", VM_ID] });
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not refresh — database down/i,
    );
    expect(screen.getByText("vm-1")).toBeInTheDocument();
    expect(screen.queryByText("Could not load this node")).toBeNull();
  });

  it("shows the error page when a refresh fails with 404", async () => {
    const stub = stubDetail();
    const { qc } = renderPage();

    await screen.findByText("vm-1");
    stub.state.vmError = { status: 404, detail: "vm not found" };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["vm", VM_ID] });
    });

    expect(await screen.findByText("Could not load this node")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(/vm not found/i);
    expect(screen.queryByText("vm-1")).toBeNull();
  });

  it("resets the action parameter when the action changes", async () => {
    stubDetail();
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    const select = screen.getByRole("combobox");
    await user.selectOptions(select, "restart_service");
    await user.type(screen.getByPlaceholderText("e.g. nginx"), "nginx");
    await user.selectOptions(select, "status");
    await user.selectOptions(select, "restart_service");

    expect(screen.getByPlaceholderText("e.g. nginx")).toHaveValue("");
  });

  it("confirms the requested mode even when the VM mode changes meanwhile", async () => {
    const stub = stubDetail();
    const user = userEvent.setup();
    const { qc } = renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByRole("button", { name: /^unrestricted$/i }));
    expect(
      await screen.findByRole("heading", { name: /enable unrestricted shell/i }),
    ).toBeInTheDocument();

    stub.state.vm = { ...stub.state.vm, exec_mode: "unrestricted" };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["vm", VM_ID] });
    });
    expect(
      await screen.findByRole("heading", { name: /enable unrestricted shell/i }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^enable unrestricted$/i }));
    await waitFor(() =>
      expect(
        stub.calls.some(
          (c) =>
            c.method === "PUT" &&
            c.url.includes(`/api/vms/${VM_ID}/exec-mode`) &&
            (c.body as { exec_mode: string }).exec_mode === "unrestricted",
        ),
      ).toBe(true),
    );
  });

  it("shows the hub detail when a mode change fails", async () => {
    stubDetail({ execModeError: { status: 422, detail: "exec mode is not allowed" } });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByRole("button", { name: /^custom$/ }));

    expect(await screen.findByText(/exec mode is not allowed/i)).toBeInTheDocument();
  });

  it("shows the hub detail when revoking fails", async () => {
    stubDetail({ revokeError: { status: 409, detail: "uninstall task already running" } });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByRole("button", { name: /revoke node/i }));
    expect(await screen.findByRole("heading", { name: /revoke node/i })).toBeInTheDocument();
    const buttons = screen.getAllByRole("button", { name: /revoke node/i });
    await user.click(buttons[buttons.length - 1]);

    expect(await screen.findByText(/uninstall task already running/i)).toBeInTheDocument();
  });

  it("focuses Cancel when a destructive confirmation opens", async () => {
    stubDetail();
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByRole("button", { name: /revoke node/i }));
    const dialog = await screen.findByRole("dialog", { name: /revoke node/i });
    expect(dialog).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /cancel/i })).toHaveFocus();
  });

  it("does not request audit or show its error for a read-only user", async () => {
    const stub = stubDetail({
      user: READONLY,
      auditError: { status: 403, detail: "operator privileges required" },
    });
    renderPage();

    await screen.findByText("vm-1");
    await waitFor(() => expect(stub.calls.some((c) => c.url.includes("/api/settings"))).toBe(true));
    expect(stub.calls.some((c) => c.url.includes("/api/audit"))).toBe(false);
    expect(screen.queryByText(/could not load activity/i)).toBeNull();
  });

  it("does not request tags or show the tag-list error for a read-only user", async () => {
    const stub = stubDetail({
      user: READONLY,
      tagsError: { status: 403, detail: "operator privileges required" },
    });
    renderPage();

    await screen.findByText("vm-1");
    await waitFor(() => expect(stub.calls.some((c) => c.url.includes("/api/settings"))).toBe(true));
    expect(stub.calls.some((c) => c.url.includes("/api/tags"))).toBe(false);
    expect(screen.queryByText(/could not load tags/i)).toBeNull();
  });

  it("requests tags and shows the tag-list error for an operator", async () => {
    const stub = stubDetail({
      user: OPERATOR,
      tagsError: { status: 500, detail: "tags unavailable" },
    });
    renderPage();

    expect(await screen.findByText(/could not load tags/i)).toHaveTextContent(/tags unavailable/i);
    expect(stub.calls.some((c) => c.url.includes("/api/tags"))).toBe(true);
  });
});
