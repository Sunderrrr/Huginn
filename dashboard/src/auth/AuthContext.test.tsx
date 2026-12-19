import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getToken, setToken } from "../api/client";
import { AuthProvider, useAuth } from "./AuthContext";

const USER = {
  id: "u1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [],
};

const CURRENT_TOKEN = "current-session-token";

function LogoutButton() {
  const { logout } = useAuth();
  return (
    <button type="button" onClick={() => void logout()}>
      Sign out
    </button>
  );
}

function renderProvider() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <LogoutButton />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

interface RecordedCall {
  url: string;
  method: string;
  headers: Record<string, string>;
}

function stubApi(logoutResponse?: () => Promise<Response>): RecordedCall[] {
  const calls: RecordedCall[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({
        url,
        method: init?.method ?? "GET",
        headers: (init?.headers ?? {}) as Record<string, string>,
      });
      if (url.includes("/api/auth/me")) {
        return Promise.resolve(
          new Response(JSON.stringify(USER), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes("/api/auth/logout")) {
        if (logoutResponse) return logoutResponse();
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
  return calls;
}

let fakeLocation: { href: string };

describe("AuthProvider logout", () => {
  beforeEach(() => {
    setToken(CURRENT_TOKEN);
    fakeLocation = { href: "" };
    vi.stubGlobal("location", fakeLocation);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("posts to /api/auth/logout with the current bearer token before clearing it", async () => {
    let resolveLogout!: (response: Response) => void;
    const logoutResponse = new Promise<Response>((resolve) => {
      resolveLogout = resolve;
    });
    const calls = stubApi(() => logoutResponse);
    renderProvider();

    fireEvent.click(screen.getByRole("button", { name: /sign out/i }));

    await waitFor(() =>
      expect(calls.some((c) => c.url.includes("/api/auth/logout"))).toBe(true),
    );
    const call = calls.find((c) => c.url.includes("/api/auth/logout"));
    expect(call?.method).toBe("POST");
    expect(call?.headers["Authorization"]).toBe(`Bearer ${CURRENT_TOKEN}`);
    expect(getToken()).toBe(CURRENT_TOKEN);
    expect(fakeLocation.href).toBe("");

    await act(async () => {
      resolveLogout(new Response(null, { status: 204 }));
    });

    await waitFor(() => expect(getToken()).toBeNull());
    expect(fakeLocation.href).toBe("/login");
  });

  it.each([
    ["HTTP 500", () => Promise.resolve(new Response("", { status: 500 }))],
    ["network error", () => Promise.reject(new Error("network down"))],
  ])("clears the token and redirects when logout fails with %s", async (_label, failure) => {
    stubApi(failure);
    renderProvider();

    fireEvent.click(screen.getByRole("button", { name: /sign out/i }));

    await waitFor(() => {
      expect(getToken()).toBeNull();
      expect(fakeLocation.href).toBe("/login");
    });
  });

  it("clears the token and redirects after the timeout when the hub never answers", async () => {
    vi.useFakeTimers();
    stubApi(() => new Promise<Response>(() => {}));
    renderProvider();

    fireEvent.click(screen.getByRole("button", { name: /sign out/i }));
    expect(getToken()).toBe(CURRENT_TOKEN);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });

    expect(getToken()).toBeNull();
    expect(fakeLocation.href).toBe("/login");
  });
});
