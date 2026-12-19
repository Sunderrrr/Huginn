import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../components/Toast";
import { setToken } from "../api/client";
import { fmtTime } from "../lib/format";
import { AccessTokensPage } from "./AccessTokensPage";

const ACTIVE_EXPIRES = "2027-01-15T12:00:00Z";
const EXPIRED_EXPIRES = "2025-03-15T12:00:00Z";
const INVALIDATED_EXPIRES = "2027-02-15T12:00:00Z";

const TOKENS = [
  {
    id: "t-active",
    name: "laptop",
    allowed_ip: null,
    created_at: "2026-10-15T03:00:00Z",
    last_used_at: null,
    expires_at: ACTIVE_EXPIRES,
    status: "active",
  },
  {
    id: "t-expired",
    name: "old-ci",
    allowed_ip: null,
    created_at: "2025-10-15T03:00:00Z",
    last_used_at: null,
    expires_at: EXPIRED_EXPIRES,
    status: "expired",
  },
  {
    id: "t-invalid",
    name: "rotated",
    allowed_ip: null,
    created_at: "2026-09-15T03:00:00Z",
    last_used_at: null,
    expires_at: INVALIDATED_EXPIRES,
    status: "invalidated",
  },
];

interface RecordedCall {
  method: string;
  url: string;
  body?: unknown;
}

function stubApi(tokens: unknown[] = TOKENS): RecordedCall[] {
  const calls: RecordedCall[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({
        method,
        url,
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
      });
      const json = (data: unknown, status = 200) =>
        Promise.resolve(
          new Response(JSON.stringify(data), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
        );
      if (url.includes("/api/mcp/tokens") && method === "GET") return json(tokens);
      if (url.includes("/api/mcp/tokens") && method === "POST") {
        return json(
          {
            id: "t-created",
            name: "ci",
            allowed_ip: null,
            token: "test-token-value",
            expires_at: "2027-01-01T00:00:00Z",
          },
          201,
        );
      }
      if (url.includes("/api/mcp/tokens/") && method === "DELETE") {
        return Promise.resolve(new Response("", { status: 204 }));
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
      <ToastProvider>
        <AccessTokensPage />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("AccessTokensPage", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("shows expiry dates, token statuses and how to recover unusable tokens", async () => {
    stubApi();
    renderPage();

    expect(await screen.findByText("laptop")).toBeInTheDocument();
    expect(screen.getByText(fmtTime(ACTIVE_EXPIRES))).toBeInTheDocument();
    expect(screen.getByText(fmtTime(EXPIRED_EXPIRES))).toBeInTheDocument();
    expect(screen.getByText(fmtTime(INVALIDATED_EXPIRES))).toBeInTheDocument();

    expect(screen.getByText("active")).toBeInTheDocument();
    expect(screen.getByText("expired")).toBeInTheDocument();
    expect(screen.getByText("invalidated")).toBeInTheDocument();
    expect(screen.getAllByText(/recreate the token/i)).toHaveLength(2);
  });

  it("creates a token with the chosen lifetime", async () => {
    const calls = stubApi();
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("laptop");

    await user.type(screen.getByPlaceholderText(/my-laptop/i), "ci");
    await user.selectOptions(screen.getByLabelText(/valid for/i), "30");
    await user.click(screen.getByRole("button", { name: /create/i }));

    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/api/mcp/tokens") &&
            (c.body as Record<string, unknown>).expires_in_days === 30,
        ),
      ).toBe(true),
    );
  });
});
