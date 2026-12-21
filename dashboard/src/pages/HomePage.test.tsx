import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../api/client";
import type { User } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { HomePage } from "./HomePage";

function makeUser(role: User["role"], username: string): User {
  return {
    id: "u1",
    username,
    email: null,
    role,
    is_active: true,
    vm_ids: [],
  };
}

function stubApi(role: User["role"], username: string, auditError?: string) {
  const calls: { url: string; method: string }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, method: init?.method ?? "GET" });
      const json = (data: unknown, status = 200) =>
        Promise.resolve(
          new Response(JSON.stringify(data), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
        );
      if (url.includes("/api/auth/me")) return json(makeUser(role, username));
      if (url.includes("/api/vms")) return json([]);
      if (url.includes("/api/settings")) return json({});
      if (url.includes("/api/schedules")) return json([]);
      if (url.includes("/api/audit")) {
        if (auditError) return json({ detail: auditError }, 403);
        return json([]);
      }
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
  return calls;
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <AuthProvider>
          <ToastProvider>
            <HomePage />
          </ToastProvider>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("HomePage audit visibility", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("does not request the audit log or show its error for a read-only user", async () => {
    const calls = stubApi("readonly", "viewer", "operator privileges required");
    renderPage();

    expect(await screen.findByRole("heading", { name: /welcome, viewer/i })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/no workers/i)).toBeInTheDocument());
    expect(calls.some((c) => c.url.includes("/api/audit"))).toBe(false);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it.each(["admin", "operator"] as const)(
    "requests the audit log and shows its error for a %s user",
    async (role) => {
      const calls = stubApi(role, "admin", "audit unavailable");
      renderPage();

      expect(await screen.findByRole("alert")).toHaveTextContent(/audit unavailable/i);
      expect(calls.some((c) => c.url.includes("/api/audit"))).toBe(true);
    },
  );
});
