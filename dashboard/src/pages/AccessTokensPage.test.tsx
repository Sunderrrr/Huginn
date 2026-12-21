import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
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
    owner_id: "u-1",
    owner_username: "alice",
    allowed_ip: null,
    rate_profile: "agent",
    created_at: "2026-10-15T03:00:00Z",
    last_used_at: null,
    expires_at: ACTIVE_EXPIRES,
    status: "active",
  },
  {
    id: "t-expired",
    name: "old-ci",
    owner_id: "u-1",
    owner_username: "alice",
    allowed_ip: null,
    rate_profile: "agent",
    created_at: "2025-10-15T03:00:00Z",
    last_used_at: null,
    expires_at: EXPIRED_EXPIRES,
    status: "expired",
  },
  {
    id: "t-invalid",
    name: "rotated",
    owner_id: "u-1",
    owner_username: "alice",
    allowed_ip: null,
    rate_profile: "agent",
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

function stubApi(
  tokens: unknown[] = TOKENS,
  role = "operator",
  options: { deletePending?: boolean; updatePending?: boolean; profilePending?: boolean } = {},
): RecordedCall[] {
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
      if (url.includes("/api/auth/me") && method === "GET") {
        return json({ id: "u-1", username: "alice", role });
      }
      if (url.includes("/api/mcp/tokens") && method === "GET") return json(tokens);
      if (url.includes("/api/mcp/tokens") && method === "POST") {
        return json(
          {
            id: "t-created",
            name: "ci",
            allowed_ip: null,
            rate_profile: "agent",
            token: "test-token-value",
            expires_at: "2027-01-01T00:00:00Z",
          },
          201,
        );
      }
      if (url.includes("/rate-profile") && method === "PUT") {
        if (options.profilePending) return new Promise<Response>(() => {});
        const body = JSON.parse(String(init?.body)) as { rate_profile: string };
        return json({ ...(tokens[0] as Record<string, unknown>), rate_profile: body.rate_profile });
      }
      if (url.includes("/api/mcp/tokens/") && method === "PATCH") {
        if (options.updatePending) return new Promise<Response>(() => {});
        const body = JSON.parse(String(init?.body)) as { allowed_ip: string | null };
        return json({ ...(tokens[0] as Record<string, unknown>), allowed_ip: body.allowed_ip });
      }
      if (url.includes("/api/mcp/tokens/") && method === "DELETE") {
        if (options.deletePending) return new Promise<Response>(() => {});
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

  it("shows edit-IP and revoke buttons only on the connected user's tokens", async () => {
    const mixedOwners = [
      { ...TOKENS[0], id: "t-own", name: "own-token", owner_id: "u-1", owner_username: "alice" },
      { ...TOKENS[0], id: "t-other", name: "bob-token", owner_id: "u-2", owner_username: "bob" },
    ];
    stubApi(mixedOwners, "admin");
    renderPage();

    const ownRow = (await screen.findByText("own-token")).closest("tr")!;
    const otherRow = screen.getByText("bob-token").closest("tr")!;
    expect(within(ownRow).getByRole("button", { name: /revoke/i })).toBeInTheDocument();
    expect(within(ownRow).getByTitle("Edit IP restriction")).toBeInTheDocument();
    expect(
      within(otherRow).queryByRole("button", { name: /revoke/i }),
    ).not.toBeInTheDocument();
    expect(
      within(otherRow).queryByTitle("Edit IP restriction"),
    ).not.toBeInTheDocument();
  });

  it("shows the hub error when the token list cannot be loaded", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/api/auth/me")) {
          return Promise.resolve(
            new Response(JSON.stringify({ id: "u-1", username: "alice", role: "operator" }), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            }),
          );
        }
        if (url.includes("/api/mcp/tokens")) {
          return Promise.resolve(
            new Response(JSON.stringify({ detail: "tokens unavailable" }), {
              status: 500,
              headers: { "Content-Type": "application/json" },
            }),
          );
        }
        return Promise.resolve(new Response("", { status: 404 }));
      }),
    );
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent(/tokens unavailable/i);
  });

  it("lets an admin see owners and change a token rate profile", async () => {
    const calls = stubApi(TOKENS, "admin");
    const user = userEvent.setup();
    renderPage();
    const select = await screen.findByLabelText(/rate profile for laptop/i);
    expect(screen.getAllByText("alice").length).toBeGreaterThan(0);

    await user.selectOptions(select, "batch");
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "PUT" &&
            c.url.includes("/api/mcp/tokens/t-active/rate-profile") &&
            (c.body as Record<string, unknown>).rate_profile === "batch",
        ),
      ).toBe(true),
    );
  });

  it("disables every revoke button while a revoke is pending", async () => {
    stubApi(
      [
        { ...TOKENS[0], id: "t-one", name: "first-token" },
        { ...TOKENS[0], id: "t-two", name: "second-token" },
      ],
      "operator",
      { deletePending: true },
    );
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("first-token");
    const buttons = screen.getAllByRole("button", { name: /revoke/i });
    expect(buttons).toHaveLength(2);

    await user.click(buttons[0]);
    await waitFor(() => expect(buttons[0]).toBeDisabled());
    expect(buttons[1]).toBeDisabled();
    confirmSpy.mockRestore();
  });

  it("disables saving the IP on another row while an update is pending", async () => {
    stubApi(
      [
        { ...TOKENS[0], id: "t-one", name: "first-token" },
        { ...TOKENS[0], id: "t-two", name: "second-token" },
      ],
      "operator",
      { updatePending: true },
    );
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("first-token");
    const editButtons = screen.getAllByTitle("Edit IP restriction");
    await user.click(editButtons[0]);
    await user.click(screen.getByRole("button", { name: "save" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "save" })).toBeDisabled());

    await user.click(screen.getByTitle("Edit IP restriction"));
    await waitFor(() => expect(screen.getByRole("button", { name: "save" })).toBeDisabled());
  });

  it("disables changing another row's rate profile while a profile update is pending", async () => {
    stubApi(
      [
        { ...TOKENS[0], id: "t-one", name: "first-token" },
        { ...TOKENS[0], id: "t-two", name: "second-token" },
      ],
      "admin",
      { profilePending: true },
    );
    const user = userEvent.setup();
    renderPage();

    const first = await screen.findByLabelText(/rate profile for first-token/i);
    const second = screen.getByLabelText(/rate profile for second-token/i);
    await user.selectOptions(first, "batch");
    await waitFor(() => expect(first).toBeDisabled());
    expect(second).toBeDisabled();
  });
});
