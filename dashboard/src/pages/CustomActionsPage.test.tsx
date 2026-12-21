import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../api/client";
import { ToastProvider } from "../components/Toast";
import { CustomActionsPage } from "./CustomActionsPage";

const ACTIONS = [
  {
    id: "a1",
    name: "first-command",
    description: "",
    commands: ["echo first"],
    argv: [["echo", "first"]],
    enabled: true,
    tag_ids: [],
    created_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "a2",
    name: "second-command",
    description: "",
    commands: ["echo second"],
    argv: [["echo", "second"]],
    enabled: true,
    tag_ids: [],
    created_at: "2026-01-01T00:00:00Z",
  },
];

function stubApi(options: { updatePending?: boolean; deletePending?: boolean } = {}) {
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
      if (url.includes("/api/actions") && method === "GET") return json(ACTIONS);
      if (url.includes("/api/actions/") && method === "PATCH") {
        if (options.updatePending) return new Promise<Response>(() => {});
        return json(ACTIONS[0]);
      }
      if (url.includes("/api/actions/") && method === "DELETE") {
        if (options.deletePending) return new Promise<Response>(() => {});
        return Promise.resolve(new Response("", { status: 204 }));
      }
      if (url.includes("/api/tags")) return json([]);
      return Promise.resolve(new Response("", { status: 404 }));
    }),
  );
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <CustomActionsPage />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("CustomActionsPage", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("disables every enable toggle while one is pending", async () => {
    stubApi({ updatePending: true });
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("first-command");
    const buttons = screen.getAllByRole("button", { name: "on" });
    expect(buttons).toHaveLength(2);

    await user.click(buttons[0]);
    await waitFor(() => expect(buttons[0]).toBeDisabled());
    expect(buttons[1]).toBeDisabled();
  });

  it("disables every delete button while one delete is pending", async () => {
    stubApi({ deletePending: true });
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const user = userEvent.setup();
    renderPage();

    await screen.findByText("first-command");
    const buttons = screen.getAllByRole("button", { name: "Delete" });
    expect(buttons).toHaveLength(2);

    await user.click(buttons[0]);
    await waitFor(() => expect(buttons[0]).toBeDisabled());
    expect(buttons[1]).toBeDisabled();
    confirmSpy.mockRestore();
  });
});
