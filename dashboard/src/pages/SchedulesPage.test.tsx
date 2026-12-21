import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../api/client";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { SchedulesPage } from "./SchedulesPage";

const ADMIN = {
  id: "u1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [],
};

const SCHEDULE = {
  id: "s1",
  name: "nightly",
  enabled: true,
  target_kind: "all_active",
  target_vm_id: null,
  target_tag_id: null,
  task_kind: "action",
  action_name: "status",
  params: {},
  command: null,
  cron_expression: "0 3 * * *",
  last_run_at: null,
  next_run_at: null,
  created_at: "2026-01-01T00:00:00Z",
};

interface RecordedCall {
  method: string;
  url: string;
  body?: unknown;
}

function stubApi(options: { deletePending?: boolean; schedules?: unknown[] } = {}) {
  const calls: RecordedCall[] = [];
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
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.includes("/api/auth/me")) return json(ADMIN);
      if (url.includes("/api/schedules") && method === "GET") return json(options.schedules ?? [SCHEDULE]);
      if (url.includes("/api/schedules") && method === "DELETE") {
        if (options.deletePending) return new Promise<Response>(() => {});
        return Promise.resolve(new Response("", { status: 204 }));
      }
      if (url.includes("/api/schedules") && method === "POST") return json(SCHEDULE, 201);
      if (url.includes("/api/vms")) return json([]);
      if (url.includes("/api/tags")) return json([]);
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
  return calls;
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <ToastProvider>
          <SchedulesPage />
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe("SchedulesPage", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("does not send an empty numeric field as zero", async () => {
    const calls = stubApi();
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("button", { name: /new schedule/i }));
    await user.type(screen.getByPlaceholderText(/nightly apt upgrade/i), "backup");
    const hourInput = screen.getByDisplayValue("3");
    await user.clear(hourInput);
    await user.click(screen.getByRole("button", { name: /create schedule/i }));

    expect(await screen.findByText(/enter valid/i)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("disables the delete button while the request is pending", async () => {
    stubApi({ deletePending: true });
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("nightly");
    const deleteButton = screen.getByRole("button", { name: /delete/i });
    await user.click(deleteButton);

    await waitFor(() => expect(deleteButton).toBeDisabled());
    confirmSpy.mockRestore();
  });

  it("disables delete on every row while a shared delete is pending", async () => {
    stubApi({
      deletePending: true,
      schedules: [
        SCHEDULE,
        { ...SCHEDULE, id: "s2", name: "weekly" },
      ],
    });
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("nightly");
    const buttons = screen.getAllByRole("button", { name: /delete/i });
    expect(buttons).toHaveLength(2);

    await user.click(buttons[0]);
    await waitFor(() => expect(buttons[0]).toBeDisabled());
    expect(buttons[1]).toBeDisabled();
    confirmSpy.mockRestore();
  });
});
