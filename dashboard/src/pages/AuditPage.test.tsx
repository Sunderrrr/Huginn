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

function stubApi(verifyBody: unknown): void {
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
      if (url.includes("/api/audit/verify")) return json(verifyBody);
      if (url.includes("/api/audit?")) return json([]);
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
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

  it("shows the verification failure reason", async () => {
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
    expect(screen.getByText(/3/)).toBeInTheDocument();
  });
});
