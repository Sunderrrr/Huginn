import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../api/client";
import type { User } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import { AddVmModal } from "./AddVmModal";
import { ToastProvider } from "./Toast";

// A placeholder enrollment token for the fixture. It is not a credential:
// the API stub never sends it anywhere. (Named so the secret scanner does
// not read it as a key.)
const SAMPLE_ENROLLMENT_TOKEN = "sample-enrollment-token";
const SHA_ABC =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const TEST_CA_PEM =
  "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";

function user(): User {
  return {
    id: "u1",
    username: "admin",
    email: null,
    role: "admin",
    is_active: true,
    vm_ids: [],
  };
}

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;

interface StubOptions {
  scriptHtml?: boolean;
  scriptStatus?: number;
  scriptPending?: boolean;
  caPem?: string;
  caStatus?: number;
  createdMaxUses?: number;
}

function stubApi(options: StubOptions = {}, onCall?: Handler) {
  const copied: string[] = [];
  const calls: { url: string; init?: RequestInit }[] = [];
  let clipboard = "";
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: {
      writeText: (t: string) => {
        clipboard = t;
        copied.push(t);
        return Promise.resolve();
      },
      readText: () => Promise.resolve(clipboard),
    },
  });
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, init });
      if (url.includes("/api/auth/me")) {
        return Promise.resolve(new Response(JSON.stringify(user()), { status: 200 }));
      }
      if (url.includes("/api/enrollment-tokens") && init?.method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "t1",
              token: SAMPLE_ENROLLMENT_TOKEN,
              label: "x",
              max_uses: options.createdMaxUses ?? 1,
              uses_count: 0,
              auto_approve: false,
              install_browser: false,
              expires_at: "2099-01-01T00:00:00Z",
              created_at: "2026-01-01T00:00:00Z",
            }),
            { status: 201 },
          ),
        );
      }
      if (url === "/install.sh" || url === "/install.ps1") {
        if (options.scriptPending) {
          return new Promise<Response>(() => {});
        }
        if (options.scriptStatus && options.scriptStatus !== 200) {
          return Promise.resolve(
            new Response("boom", { status: options.scriptStatus }),
          );
        }
        if (options.scriptHtml) {
          return Promise.resolve(
            new Response("<!doctype html><html><body>app</body></html>", {
              status: 200,
              headers: { "Content-Type": "text/html" },
            }),
          );
        }
        return Promise.resolve(
          new Response("abc", {
            status: 200,
            headers: { "Content-Type": "text/x-shellscript" },
          }),
        );
      }
      if (url === "/caddy-root.crt") {
        if (options.caStatus) {
          return Promise.resolve(
            new Response("boom", { status: options.caStatus }),
          );
        }
        if (options.caPem) {
          return Promise.resolve(
            new Response(options.caPem, {
              status: 200,
              headers: { "Content-Type": "application/x-pem-file" },
            }),
          );
        }
        return Promise.resolve(new Response("not found", { status: 404 }));
      }
      if (onCall) return Promise.resolve(onCall(url, init));
      return Promise.resolve(new Response("[]", { status: 200 }));
    }),
  );
  return { copied, calls };
}

function renderModal(open = true) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <ToastProvider>
          <AddVmModal open={open} onClose={() => {}} />
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe("AddVmModal", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("copies the verified Windows command when Windows is selected", async () => {
    const { copied, calls } = stubApi({ caPem: TEST_CA_PEM });
    renderModal();

    // Create the invite: the OS selector appears with the command.
    fireEvent.click(await screen.findByRole("button", { name: /Create invite/i }));
    await screen.findByText(/One-line install \(bash\)/);

    // Select Windows.
    fireEvent.click(screen.getByRole("button", { name: /Windows/i }));

    // The displayed command is the PowerShell one, with the script and CA pins.
    await waitFor(() =>
      expect(screen.getByText(/One-line install \(PowerShell/)).toBeInTheDocument(),
    );
    expect(await screen.findByText(/install\.ps1/)).toBeInTheDocument();
    expect(screen.queryByText(/install\.sh/)).toBeNull();

    // And the copy button copies that same verified command.
    fireEvent.click(screen.getByRole("button", { name: "copy install command" }));
    await waitFor(() => expect(copied.length).toBeGreaterThan(0));
    const command = copied[copied.length - 1];
    expect(command).toContain("install.ps1");
    expect(command).not.toContain("install.sh");
    expect(command).toContain("-SkipCertificateCheck");
    expect(command).toContain("Get-FileHash");
    expect(command).toContain(SHA_ABC);
    expect(command).toContain(`-CaSha256 "${SHA_ABC}"`);
    // The command must bind the parameters: `irm | iex` cannot.
    expect(command).toContain("-File $installer -HUB_URL");
    expect(command).not.toContain("| iex");
    // The enrollment token is passed as an argument, never as a request URL.
    for (const call of calls) {
      expect(call.url).not.toContain(SAMPLE_ENROLLMENT_TOKEN);
    }
  });

  it("copies the verified Linux command when Linux is selected", async () => {
    const { copied } = stubApi();
    renderModal();
    fireEvent.click(await screen.findByRole("button", { name: /Create invite/i }));
    expect(await screen.findByText(/sha256sum -c -/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "copy install command" }));
    await waitFor(() => expect(copied.length).toBeGreaterThan(0));
    const command = copied[copied.length - 1];
    expect(command).toContain("install.sh");
    expect(command).toContain("sha256sum -c -");
    expect(command).toContain("bash \"$tmp\"");
    // /caddy-root.crt was absent (public certificate): no CA_SHA256.
    expect(command).not.toContain("CA_SHA256");
  });

  it("includes the CA fingerprint when /caddy-root.crt is served", async () => {
    const { copied } = stubApi({ caPem: TEST_CA_PEM });
    renderModal();
    fireEvent.click(await screen.findByRole("button", { name: /Create invite/i }));
    expect(
      await screen.findByText(new RegExp(`CA_SHA256=${SHA_ABC}`)),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "copy install command" }));
    await waitFor(() => expect(copied.length).toBeGreaterThan(0));
    expect(copied[copied.length - 1]).toContain(`CA_SHA256=${SHA_ABC}`);
  });

  it("shows an error and no command when the script response is the HTML SPA", async () => {
    stubApi({ scriptHtml: true });
    renderModal();
    fireEvent.click(await screen.findByRole("button", { name: /Create invite/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/HTML|verified/i);
    expect(screen.queryByText(/install\.sh/)).toBeNull();
    expect(screen.queryByText(/curl -fsSLk/)).toBeNull();
    expect(screen.queryByRole("button", { name: "copy install command" })).toBeNull();
  });

  it("shows an error and no command when the installer returns 500", async () => {
    stubApi({ scriptStatus: 500 });
    renderModal();
    fireEvent.click(await screen.findByRole("button", { name: /Create invite/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/500/);
    expect(screen.queryByText(/install\.sh/)).toBeNull();
  });

  it("shows an error and no command when crypto.subtle is unavailable", async () => {
    stubApi();
    vi.stubGlobal("crypto", {});
    renderModal();
    fireEvent.click(await screen.findByRole("button", { name: /Create invite/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/subtle/i);
    expect(screen.queryByText(/install\.sh/)).toBeNull();
  });

  it("aborts the script fetch when the dialog is closed", async () => {
    const { calls } = stubApi({ scriptPending: true });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const tree = (open: boolean) => (
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <ToastProvider>
            <AddVmModal open={open} onClose={() => {}} />
          </ToastProvider>
        </AuthProvider>
      </QueryClientProvider>
    );
    const { rerender } = render(tree(true));

    await waitFor(() =>
      expect(calls.some((c) => c.url === "/install.sh")).toBe(true),
    );
    const scriptCall = calls.find((c) => c.url === "/install.sh");
    expect(scriptCall?.init?.signal?.aborted).toBe(false);

    rerender(tree(false));
    await waitFor(() => expect(scriptCall?.init?.signal?.aborted).toBe(true));
  });

  it("describes a single-use token and says it is shown only once", async () => {
    stubApi({ createdMaxUses: 1 });
    renderModal();
    fireEvent.click(await screen.findByRole("button", { name: /Create invite/i }));
    const text = await screen.findByText(/single-use/i);
    expect(text).toHaveTextContent(/shown only once/i);
  });

  it("describes a reusable token and says it is shown only once", async () => {
    stubApi({ createdMaxUses: 0 });
    renderModal();
    fireEvent.click(screen.getByRole("checkbox", { name: /Reusable/i }));
    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    const text = await screen.findByText(/token is reusable/i);
    expect(text).toHaveTextContent(/shown only once/i);
    expect(text).not.toHaveTextContent(/single-use/i);
  });

  it("describes a 25-use token as valid for 25 enrollments, shown only once", async () => {
    stubApi({ createdMaxUses: 25 });
    renderModal();
    fireEvent.click(
      screen.getByRole("checkbox", { name: /Auto-approve enrolled VMs/i }),
    );
    fireEvent.change(screen.getByLabelText(/^uses$/i), {
      target: { value: "25" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    const text = await screen.findByText(/valid for 25 enrollments/i);
    expect(text).toHaveTextContent(/shown only once/i);
    expect(text).not.toHaveTextContent(/single-use/i);
  });

  it("defaults auto-approve tokens to a one-hour, one-use token", async () => {
    const { calls } = stubApi();
    renderModal();

    const auto = screen.getByRole("checkbox", {
      name: /Auto-approve enrolled VMs/i,
    });
    fireEvent.click(auto);
    expect(auto).toBeChecked();
    expect(screen.getByLabelText(/^uses$/i)).toHaveValue(1);

    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.url.includes("/api/enrollment-tokens") &&
            c.init?.method === "POST",
        ),
      ).toBe(true),
    );
    const post = calls.find(
      (c) =>
        c.url.includes("/api/enrollment-tokens") && c.init?.method === "POST",
    );
    const sent = JSON.parse(String(post?.init?.body));
    expect(sent).toMatchObject({
      ttl_seconds: 3600,
      max_uses: 1,
      auto_approve: true,
    });
  });

  it("sends the configured number of uses for an auto-approve token", async () => {
    const { calls } = stubApi();
    renderModal();

    fireEvent.click(
      screen.getByRole("checkbox", { name: /Auto-approve enrolled VMs/i }),
    );
    const uses = screen.getByLabelText(/^uses$/i);
    fireEvent.change(uses, { target: { value: "25" } });
    expect(uses).toHaveValue(25);

    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.url.includes("/api/enrollment-tokens") &&
            c.init?.method === "POST",
        ),
      ).toBe(true),
    );
    const post = calls.find(
      (c) =>
        c.url.includes("/api/enrollment-tokens") && c.init?.method === "POST",
    );
    expect(JSON.parse(String(post?.init?.body))).toMatchObject({
      ttl_seconds: 3600,
      max_uses: 25,
      auto_approve: true,
    });
  });

  it.each(["0", "1001", "1.5", ""])(
    "disables creation and explains an invalid uses value (%j)",
    async (value) => {
      stubApi();
      renderModal();

      fireEvent.click(
        screen.getByRole("checkbox", { name: /Auto-approve enrolled VMs/i }),
      );
      const uses = screen.getByLabelText(/^uses$/i);
      fireEvent.change(uses, { target: { value } });

      expect(screen.getByRole("button", { name: /Create invite/i })).toBeDisabled();
      expect(screen.getByRole("alert")).toHaveTextContent(/1.*1000/);
    },
  );

  it("restores single use when auto-approve is unchecked", async () => {
    const { calls } = stubApi();
    renderModal();

    const auto = screen.getByRole("checkbox", {
      name: /Auto-approve enrolled VMs/i,
    });
    fireEvent.click(auto);
    fireEvent.click(auto);

    expect(screen.queryByLabelText(/^uses$/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.url.includes("/api/enrollment-tokens") &&
            c.init?.method === "POST",
        ),
      ).toBe(true),
    );
    const post = calls.find(
      (c) =>
        c.url.includes("/api/enrollment-tokens") && c.init?.method === "POST",
    );
    expect(JSON.parse(String(post?.init?.body))).toMatchObject({
      max_uses: 1,
      auto_approve: false,
    });
  });

  it("restores unlimited uses when reusable is selected after unchecking auto-approve", async () => {
    const { calls } = stubApi();
    renderModal();

    const auto = screen.getByRole("checkbox", {
      name: /Auto-approve enrolled VMs/i,
    });
    fireEvent.click(auto);
    fireEvent.click(auto);
    fireEvent.click(screen.getByRole("checkbox", { name: /Reusable/i }));

    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.url.includes("/api/enrollment-tokens") &&
            c.init?.method === "POST",
        ),
      ).toBe(true),
    );
    const post = calls.find(
      (c) =>
        c.url.includes("/api/enrollment-tokens") && c.init?.method === "POST",
    );
    expect(JSON.parse(String(post?.init?.body))).toMatchObject({
      max_uses: 0,
      auto_approve: false,
    });
  });

  it("resets the uses field to 1 after adding another invitation", async () => {
    const { calls } = stubApi();
    renderModal();

    fireEvent.click(
      screen.getByRole("checkbox", { name: /Auto-approve enrolled VMs/i }),
    );
    fireEvent.change(screen.getByLabelText(/^uses$/i), {
      target: { value: "25" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.url.includes("/api/enrollment-tokens") &&
            c.init?.method === "POST",
        ),
      ).toBe(true),
    );

    fireEvent.click(screen.getByRole("button", { name: "Add another" }));
    fireEvent.click(
      screen.getByRole("checkbox", { name: /Auto-approve enrolled VMs/i }),
    );
    expect(screen.getByLabelText(/^uses$/i)).toHaveValue(1);
  });

  it("forces a finite duration and limited uses when auto-approve is enabled", async () => {
    const { calls } = stubApi();
    renderModal();

    const expires = screen.getByRole("combobox") as HTMLSelectElement;
    fireEvent.change(expires, { target: { value: "0" } });
    expect(expires.value).toBe("0");

    const reusable = screen.getByRole("checkbox", { name: /Reusable/i });
    fireEvent.click(reusable);
    expect(reusable).toBeChecked();

    const auto = screen.getByRole("checkbox", {
      name: /Auto-approve enrolled VMs/i,
    });
    fireEvent.click(auto);

    expect(expires.value).toBe("3600");
    expect(screen.getByRole("option", { name: "Never" })).toBeDisabled();
    expect(screen.getByRole("option", { name: "30 days" })).toBeDisabled();
    expect(reusable).not.toBeChecked();
    expect(reusable).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: /Create invite/i }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.url.includes("/api/enrollment-tokens") &&
            c.init?.method === "POST",
        ),
      ).toBe(true),
    );
    const post = calls.find(
      (c) =>
        c.url.includes("/api/enrollment-tokens") && c.init?.method === "POST",
    );
    const sent = JSON.parse(String(post?.init?.body));
    expect(sent).toMatchObject({
      ttl_seconds: 3600,
      max_uses: 1,
      auto_approve: true,
    });
  });

  it("flags legacy unlimited auto-approve tokens in the list", async () => {    const base = {
      uses_count: 0,
      install_browser: false,
      revoked_at: null,
      created_at: "2026-01-01T00:00:00Z",
    };
    const tokens = [
      {
        ...base,
        id: "no-uses",
        label: "legacy-no-uses",
        max_uses: 0,
        auto_approve: true,
        expires_at: "2099-01-01T00:00:00Z",
      },
      {
        ...base,
        id: "no-expiry",
        label: "legacy-no-expiry",
        max_uses: 5,
        auto_approve: true,
        expires_at: "9999-12-31T23:59:59Z",
      },
      {
        ...base,
        id: "limited",
        label: "limited-auto",
        max_uses: 5,
        auto_approve: true,
        expires_at: "2099-01-01T00:00:00Z",
      },
    ];
    stubApi({}, (url, init) => {
      if (
        url.includes("/api/enrollment-tokens") &&
        init?.method === "GET"
      ) {
        return new Response(JSON.stringify(tokens), { status: 200 });
      }
      return new Response("[]", { status: 200 });
    });
    renderModal();

    expect(await screen.findByText("legacy-no-uses")).toBeInTheDocument();
    expect(screen.getByText("limited-auto")).toBeInTheDocument();
    expect(screen.getAllByText(/auto-approve ignored/i)).toHaveLength(2);
  });

  it("disables every revoke button while a revocation is pending", async () => {
    const base = {
      uses_count: 0,
      max_uses: 1,
      auto_approve: false,
      install_browser: false,
      revoked_at: null,
      expires_at: "2099-01-01T00:00:00Z",
      created_at: "2026-01-01T00:00:00Z",
    };
    const tokens = [
      { ...base, id: "t1", label: "first-invite" },
      { ...base, id: "t2", label: "second-invite" },
    ];
    stubApi({}, (url, init) => {
      const method = init?.method ?? "GET";
      if (url.includes("/api/enrollment-tokens") && method === "GET") {
        return new Response(JSON.stringify(tokens), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/enrollment-tokens") && method === "DELETE") {
        return new Promise<Response>(() => {});
      }
      return new Response("[]", { status: 200 });
    });
    renderModal();

    expect(await screen.findByText("first-invite")).toBeInTheDocument();
    const buttons = screen.getAllByRole("button", { name: "Revoke" });
    expect(buttons).toHaveLength(2);

    fireEvent.click(buttons[0]);
    await waitFor(() => expect(buttons[0]).toBeDisabled());
    expect(buttons[1]).toBeDisabled();
  });
});
