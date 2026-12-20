import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { setToken } from "../api/client";
import { SettingsPage } from "./SettingsPage";

const ADMIN = {
  id: "u1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  vm_ids: [],
};

const SHA_AMD = "1".repeat(64);
const SHA_ARM = "2".repeat(64);
const PROPOSED_AMD = "3".repeat(64);
const PROPOSED_ARM = "4".repeat(64);

const SETTINGS = {
  target_worker_version: "1.0.0",
  target_release_repo: "org/huginn",
  allowed_release_domains: ["github.com"],
  auto_update_enabled: true,
  updated_at: "2026-10-15T03:00:00Z",
  enrollment_base_url: "",
  browser_engine_version: "v0.2.4",
  browser_engine_sha256_amd64: SHA_AMD,
  browser_engine_sha256_arm64: SHA_ARM,
  browser_engine_auto_update: true,
  browser_engine_check_time: "03:00",
  browser_engine_last_check_at: "2026-10-15T03:00:00Z",
  browser_engine_last_check_result: "proposed: v0.2.5",
  browser_engine_proposal_version: "v0.2.5",
  browser_engine_proposal_sha256_amd64: PROPOSED_AMD,
  browser_engine_proposal_sha256_arm64: PROPOSED_ARM,
  browser_engine_proposal_at: "2026-10-15T03:00:00Z",
  browser_engine_proposal_digest_changed: true,
};

interface RecordedCall {
  method: string;
  url: string;
  body?: unknown;
}

function stubApi(settings: Record<string, unknown> = SETTINGS): RecordedCall[] {
  const calls: RecordedCall[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      const json = (data: unknown, status = 200) =>
        Promise.resolve(
          new Response(JSON.stringify(data), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
        );
      if (url.includes("/api/auth/me")) return json(ADMIN);
      if (url.includes("/api/settings")) return json(settings);
      if (url.includes("/api/browser-engine/approve")) return json({ result: "approved" });
      if (url.includes("/api/browser-engine/dismiss")) return json({ result: "dismissed" });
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
          <SettingsPage />
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe("SettingsPage browser engine proposal", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("shows the pinned engine and the proposed release with both digests", async () => {
    stubApi();
    renderPage();
    expect(await screen.findByDisplayValue("v0.2.4")).toBeInTheDocument();
    expect(await screen.findByText("v0.2.5")).toBeInTheDocument();
    expect(screen.getByText(PROPOSED_AMD)).toBeInTheDocument();
    expect(screen.getByText(PROPOSED_ARM)).toBeInTheDocument();
    expect(screen.getByText(/digest changed/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /approve/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /dismiss/i })).toBeInTheDocument();
  });

  it("approves the exact proposal coordinates", async () => {
    const calls = stubApi();
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /approve/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/api/browser-engine/approve") &&
            JSON.stringify(c.body) ===
              JSON.stringify({
                version: "v0.2.5",
                sha256_amd64: PROPOSED_AMD,
                sha256_arm64: PROPOSED_ARM,
              }),
        ),
      ).toBe(true),
    );
  });

  it("dismisses the proposal with its exact coordinates", async () => {
    const calls = stubApi();
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /dismiss/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/api/browser-engine/dismiss") &&
            JSON.stringify(c.body) ===
              JSON.stringify({
                version: "v0.2.5",
                sha256_amd64: PROPOSED_AMD,
                sha256_arm64: PROPOSED_ARM,
              }),
        ),
      ).toBe(true),
    );
  });
});
