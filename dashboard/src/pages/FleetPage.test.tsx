import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../api/client";
import type { Tag, User, VM } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { FleetPage } from "./FleetPage";

const ADMIN: User = {
  id: "u1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [],
};

const TAG_A: Tag = { id: "tag-a", name: "alpha", color: "#ff0000", created_at: "2026-01-01T00:00:00Z" };
const TAG_B: Tag = { id: "tag-b", name: "beta", color: "#00ff00", created_at: "2026-01-01T00:00:00Z" };

function vm(overrides: Partial<VM> = {}): VM {
  return {
    id: "11111111-1111-1111-1111-111111111111",
    name: "vm-1",
    hostname: "h1",
    ip_address: "1.2.3.4",
    arch: "amd64",
    os: "linux",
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

interface RecordedCall {
  method: string;
  url: string;
  body?: unknown;
}

interface StubOptions {
  vms?: VM[];
  tags?: Tag[];
  vmsError?: { status: number; detail: string };
  approveError?: { status: number; detail: string };
  approvePending?: boolean;
  bulkResults?: { vm_id: string; task_id: string | null; status: string; error: string | null }[];
}

function json(data: unknown, status = 200): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(data), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

function stubApi(options: StubOptions = {}) {
  const calls: RecordedCall[] = [];
  const state = { vms: options.vms ?? [], bulkResults: options.bulkResults ?? [] };
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.includes("/api/auth/me")) return json(ADMIN);
      if (url.includes("/api/enrollment-tokens")) return json([]);
      if (url.includes("/api/settings")) return json({});
      if (url.includes("/api/tags")) return json(options.tags ?? []);
      if (url.includes("/api/vms/bulk/actions") && method === "POST") {
        return json(state.bulkResults);
      }
      if (url.includes("/api/vms/") && url.endsWith("/approve") && method === "POST") {
        if (options.approveError) {
          return json({ detail: options.approveError.detail }, options.approveError.status);
        }
        if (options.approvePending) return new Promise<Response>(() => {});
        return json(state.vms.find((v) => url.includes(v.id)) ?? vm());
      }
      if (url.includes("/api/vms")) {
        if (options.vmsError) {
          return json({ detail: options.vmsError.detail }, options.vmsError.status);
        }
        return json(state.vms);
      }
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
  return {
    calls,
    state,
    setBulkResults(results: StubOptions["bulkResults"]) {
      state.bulkResults = results ?? [];
    },
  };
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const result = render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/fleet"]}>
        <AuthProvider>
          <ToastProvider>
            <Routes>
              <Route path="/fleet" element={<FleetPage />} />
              <Route path="/vm/:id" element={<div>VM detail route</div>} />
            </Routes>
          </ToastProvider>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...result, qc };
}

describe("FleetPage", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("drops a hidden or revoked VM from the bulk selection and count", async () => {
    const vm1 = vm({ id: "vm-1", name: "vm-1", tags: [TAG_A] });
    const vm2 = vm({ id: "vm-2", name: "vm-2", tags: [TAG_B] });
    const { calls } = stubApi({
      vms: [vm1, vm2],
      tags: [TAG_A, TAG_B],
      bulkResults: [{ vm_id: "vm-1", task_id: "t1", status: "queued", error: null }],
    });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByLabelText("select vm-1"));
    await user.click(screen.getByLabelText("select vm-2"));
    expect(screen.getByText("2 selected")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /alpha/i }));
    expect(await screen.findByText("1 selected")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Run on 1/ }));

    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/api/vms/bulk/actions") &&
            JSON.stringify((c.body as { vm_ids: string[] }).vm_ids) === JSON.stringify(["vm-1"]),
        ),
      ).toBe(true),
    );
  });

  it("removes a revoked VM from the bulk selection after a refetch", async () => {
    const vm1 = vm({ id: "vm-1", name: "vm-1" });
    const vm2 = vm({ id: "vm-2", name: "vm-2" });
    const { calls, state } = stubApi({
      vms: [vm1, vm2],
      tags: [],
      bulkResults: [{ vm_id: "vm-1", task_id: "t1", status: "queued", error: null }],
    });
    const user = userEvent.setup();
    const { qc } = renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByLabelText("select vm-1"));
    await user.click(screen.getByLabelText("select vm-2"));

    state.vms = [vm1, { ...vm2, state: "revoked" }];
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["vms"] });
    });

    expect(await screen.findByText("1 selected")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Run on 1/ }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/api/vms/bulk/actions") &&
            JSON.stringify((c.body as { vm_ids: string[] }).vm_ids) === JSON.stringify(["vm-1"]),
        ),
      ).toBe(true),
    );
  });

  it("resets the bulk parameter when the action changes", async () => {
    stubApi({ vms: [vm({ id: "vm-1", name: "vm-1" })], tags: [] });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByLabelText("select vm-1"));
    const select = screen.getByRole("combobox");
    await user.selectOptions(select, "restart_service");
    await user.type(screen.getByPlaceholderText("e.g. nginx"), "nginx");
    await user.selectOptions(select, "metrics");
    await user.selectOptions(select, "restart_service");

    expect(screen.getByPlaceholderText("e.g. nginx")).toHaveValue("");
  });

  it("shows the hub error and a retry button when loading fails", async () => {
    stubApi({ vmsError: { status: 500, detail: "database down" } });
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent(/database down/i);
    expect(screen.getByRole("button", { name: /retry/i })).toBeInTheDocument();
    expect(screen.queryByText("No nodes enrolled")).toBeNull();
  });

  it("shows a filter-empty message instead of No nodes enrolled", async () => {
    stubApi({
      vms: [vm({ id: "vm-1", name: "vm-1", tags: [TAG_A] })],
      tags: [TAG_A, TAG_B],
    });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByRole("button", { name: /beta/i }));

    expect(await screen.findByText(/no nodes match/i)).toBeInTheDocument();
    expect(screen.queryByText("No nodes enrolled")).toBeNull();
  });

  it("keeps the refused VM list on screen until dismissed", async () => {
    const vm1 = vm({ id: "vm-1", name: "vm-1" });
    const vm2 = vm({ id: "vm-2", name: "vm-2" });
    stubApi({
      vms: [vm1, vm2],
      tags: [],
      bulkResults: [
        { vm_id: "vm-1", task_id: "t1", status: "queued", error: null },
        { vm_id: "vm-2", task_id: null, status: "error", error: "vm is revoked by admin" },
      ],
    });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-2");
    await user.click(screen.getByLabelText("select vm-1"));
    await user.click(screen.getByLabelText("select vm-2"));
    await user.click(screen.getByRole("button", { name: /Run on 2/ }));

    expect(await screen.findByText("Dispatched on 1 VM(s), 1 refused")).toBeInTheDocument();
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/vm-2.*vm is revoked by admin/i);
    expect(alert).not.toHaveTextContent(/vm-1/);

    await user.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("replaces the refused VM list on the next bulk action", async () => {
    const vm1 = vm({ id: "vm-1", name: "vm-1" });
    const vm2 = vm({ id: "vm-2", name: "vm-2" });
    const stub = stubApi({
      vms: [vm1, vm2],
      tags: [],
      bulkResults: [
        { vm_id: "vm-2", task_id: null, status: "error", error: "vm is revoked by admin" },
      ],
    });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-2");
    await user.click(screen.getByLabelText("select vm-2"));
    await user.click(screen.getByRole("button", { name: /Run on 1/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/vm is revoked by admin/i);

    stub.setBulkResults([
      { vm_id: "vm-1", task_id: null, status: "error", error: "action not allowed" },
    ]);
    await user.click(screen.getByLabelText("select vm-1"));
    await user.click(screen.getByRole("button", { name: /Run on 1/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/vm-1.*action not allowed/i);
    expect(screen.getByRole("alert")).not.toHaveTextContent(/vm-2/);
  });

  it("opens a VM with a real keyboard link while keeping row click navigation", async () => {
    stubApi({
      vms: [vm({ id: "vm-1", name: "vm-1" }), vm({ id: "vm-2", name: "vm-2" })],
      tags: [],
    });
    const user = userEvent.setup();
    renderPage();

    const link = await screen.findByRole("link", { name: "vm-1" });
    expect(link).toHaveAttribute("href", "/vm/vm-1");
    link.focus();
    await user.keyboard("{Enter}");
    expect(await screen.findByText("VM detail route")).toBeInTheDocument();
  });

  it("navigates when the row is clicked", async () => {
    stubApi({ vms: [vm({ id: "vm-1", name: "vm-1" })], tags: [] });
    const user = userEvent.setup();
    renderPage();

    const row = (await screen.findByText("vm-1")).closest("tr")!;
    await user.click(row);
    expect(await screen.findByText("VM detail route")).toBeInTheDocument();
  });

  it("names the table and fields, labels the action column, and exposes tag filter state", async () => {
    stubApi({
      vms: [vm({ id: "vm-1", name: "vm-1", tags: [TAG_A] })],
      tags: [TAG_A],
    });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    expect(screen.getByRole("table", { name: /fleet/i })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /actions/i })).toBeInTheDocument();

    const filter = screen.getByRole("button", { name: /alpha/i });
    expect(filter).toHaveAttribute("aria-pressed", "false");
    await user.click(filter);
    expect(filter).toHaveAttribute("aria-pressed", "true");

    await user.click(screen.getByLabelText("select vm-1"));
    expect(screen.getByRole("combobox", { name: /bulk action/i })).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: /bulk action/i }), "restart_service");
    expect(screen.getByRole("textbox", { name: /service/i })).toBeInTheDocument();
  });

  it("shows the pending spinner only on the VM being approved", async () => {
    const vm1 = vm({ id: "vm-1", name: "vm-1", state: "pending" });
    const vm2 = vm({ id: "vm-2", name: "vm-2", state: "pending" });
    stubApi({ vms: [vm1, vm2], tags: [], approvePending: true });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    const row1 = screen.getByText("vm-1").closest("tr")!;
    const row2 = screen.getByText("vm-2").closest("tr")!;
    const button1 = row1.querySelector("button")!;
    const button2 = row2.querySelector("button")!;

    await user.click(button1);

    await waitFor(() => expect(button1.querySelector(".spin")).not.toBeNull());
    const spinner = button1.querySelector(".spin")!;
    expect(button1).toBeDisabled();
    expect(button1).toHaveAttribute("aria-busy", "true");
    expect(button1).toHaveAccessibleName("Approve");
    expect(spinner).toHaveAttribute("aria-hidden", "true");
    expect(spinner).not.toHaveAttribute("role");
    expect(screen.queryByRole("status")).toBeNull();
    expect(button2).toBeDisabled();
    expect(button2.querySelector(".spin")).toBeNull();
    expect(button2).toHaveTextContent("Approve");
  });

  it("shows the hub detail when approving a VM fails", async () => {
    stubApi({
      vms: [vm({ id: "vm-1", name: "vm-1", state: "pending" })],
      tags: [],
      approveError: { status: 403, detail: "admin role required" },
    });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("vm-1");
    await user.click(screen.getByRole("button", { name: /approve/i }));

    expect(await screen.findByText(/admin role required/i)).toBeInTheDocument();
  });
});
