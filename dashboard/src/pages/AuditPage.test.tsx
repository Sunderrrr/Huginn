import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { setToken } from "../api/client";
import { AuditPage } from "./AuditPage";

const ADMIN = {
  id: "u1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [],
};

function stubApi(verifyBody: unknown): ReturnType<typeof vi.fn> {
  const fetchMock = vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    const json = (data: unknown) =>
      Promise.resolve(
        new Response(JSON.stringify(data), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    if (url.includes("/api/auth/me")) return json(ADMIN);
    if (url.includes("/api/audit/verify")) return json(verifyBody);
    if (url.includes("/api/audit?")) return json([]);
    return Promise.resolve(new Response("", { status: 404 }));
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <ToastProvider>
          <AuditPage />
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe("AuditPage", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("does not verify the chain automatically on load", async () => {
    const fetchMock = stubApi({
      intact: true,
      rows: 1,
      legacy_rows: 0,
      head_hash: "a".repeat(64),
      last_id: 1,
    });
    renderPage();

    await screen.findByText(/not verified yet/i);
    const urls = fetchMock.mock.calls.map((call) => String(call[0]));
    expect(urls.some((url) => url.includes("/api/audit/verify"))).toBe(false);
  });

  it("shows the verification failure reason and id in the persistent panel", async () => {
    stubApi({
      intact: false,
      rows: 4,
      legacy_rows: 0,
      head_hash: "a".repeat(64),
      last_id: 4,
      reason: "broken_link",
      at_id: 3,
    });
    const user = userEvent.setup();
    renderPage();

    const button = await screen.findByRole("button", { name: /verify chain/i });
    await user.click(button);

    expect(await screen.findByText(/broken_link/)).toBeInTheDocument();
    expect(screen.getByText(/at id: 3/)).toBeInTheDocument();
    expect(screen.getByText(/chain broken/i)).toBeInTheDocument();
    expect(screen.getByText(/rows: 4/)).toBeInTheDocument();
    expect(screen.getByText(/legacy rows: 0/)).toBeInTheDocument();
    expect(screen.getByText(/last id: 4/)).toBeInTheDocument();
    expect(screen.getByText(/head: a{12}/)).toBeInTheDocument();
    expect(screen.getByText(/checked/i)).toBeInTheDocument();
  });

  it("shows an intact chain in the persistent panel", async () => {
    stubApi({
      intact: true,
      rows: 12,
      legacy_rows: 2,
      head_hash: "b".repeat(64),
      last_id: 12,
    });
    const user = userEvent.setup();
    renderPage();

    const button = await screen.findByRole("button", { name: /verify chain/i });
    await user.click(button);

    expect(await screen.findByText(/chain intact/i)).toBeInTheDocument();
    expect(screen.getByText(/rows: 12/)).toBeInTheDocument();
    expect(screen.getByText(/legacy rows: 2/)).toBeInTheDocument();
    expect(screen.getByText(/last id: 12/)).toBeInTheDocument();
    expect(screen.getByText(/head: b{12}/)).toBeInTheDocument();
    expect(screen.queryByText(/reason:/i)).toBeNull();
  });

  it("lists the grouped audit event types", async () => {
    stubApi({ intact: true, rows: 0, legacy_rows: 0, head_hash: "", last_id: 0 });
    renderPage();

    await screen.findByRole("option", { name: "browser_task" });
    for (const type of [
      "mcp_token_created",
      "backup_created",
      "tag_create",
      "schedule_create",
      "custom_action_created",
      "scheduled_action",
      "user_vm_access_changed",
      "login_password_ok_mfa_pending",
      "task_cancelled",
    ]) {
      expect(screen.getByRole("option", { name: type })).toBeInTheDocument();
    }
  });
});
