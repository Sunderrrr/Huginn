import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../api/client";
import { ToastProvider } from "../components/Toast";
import { AccountPage } from "./AccountPage";

const ME = {
  id: "u1",
  username: "alice",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [],
  totp_enabled: false,
};

const PASSKEYS = [
  {
    id: "p1",
    name: "laptop",
    created_at: "2026-01-01T00:00:00Z",
    last_used_at: null,
    transports: null,
  },
  {
    id: "p2",
    name: "phone",
    created_at: "2026-01-02T00:00:00Z",
    last_used_at: null,
    transports: null,
  },
];

function stubApi() {
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const json = (data: unknown, status = 200) =>
        Promise.resolve(
          new Response(JSON.stringify(data), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
        );
      if (url.includes("/api/auth/me")) return json(ME);
      if (url.includes("/api/auth/mfa/webauthn/credentials") && method === "GET") {
        return json(PASSKEYS);
      }
      if (url.includes("/api/auth/mfa/webauthn/credentials") && method === "DELETE") {
        return new Promise<Response>(() => {});
      }
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <AccountPage />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("AccountPage passkeys", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("disables every remove button while a passkey deletion is pending", async () => {
    stubApi();
    const user = userEvent.setup();
    renderPage();

    expect(await screen.findByText("laptop")).toBeInTheDocument();
    const buttons = screen.getAllByRole("button", { name: "Remove" });
    expect(buttons).toHaveLength(2);

    await user.click(buttons[0]);
    await waitFor(() => expect(buttons[0]).toBeDisabled());
    expect(buttons[1]).toBeDisabled();
  });
});
