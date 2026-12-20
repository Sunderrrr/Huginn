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

type Handler = (url: string, init?: RequestInit) => Response;

interface StubOptions {
  scriptHtml?: boolean;
  scriptStatus?: number;
  scriptPending?: boolean;
  caPem?: string;
  caStatus?: number;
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
              max_uses: 1,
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
});
