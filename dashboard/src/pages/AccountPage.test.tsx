import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { ToastProvider } from "../components/Toast";
import { setToken } from "../api/client";
import { AccountPage } from "./AccountPage";

vi.mock("qrcode", () => ({
  default: { toDataURL: vi.fn().mockResolvedValue("data:image/png;base64,qr") },
}));

vi.mock("@simplewebauthn/browser", () => ({
  startRegistration: vi.fn().mockResolvedValue({ id: "new-cred", response: {} }),
  startAuthentication: vi.fn().mockResolvedValue({ id: "old-cred", response: {} }),
}));

const USER = {
  id: "u1",
  username: "alice",
  email: "alice@example.com",
  role: "admin",
  is_active: true,
  vm_ids: [],
  totp_enabled: false,
  passkey_count: 0,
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

interface RecordedCall {
  method: string;
  url: string;
  body?: unknown;
}

interface StubOptions {
  passkeys?: typeof PASSKEYS;
  hold?: (method: string, url: string) => boolean;
}

function stubApi(options: StubOptions = {}) {
  const calls: RecordedCall[] = [];
  let releaseHeld: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    releaseHeld = resolve;
  });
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
      const respond = () => {
        if (url.includes("/api/auth/me")) return json(USER);
        if (url.includes("/api/auth/mfa/webauthn/credentials")) {
          if (method === "DELETE") return new Promise<Response>(() => {});
          return json(options.passkeys ?? []);
        }
        if (url.includes("/api/auth/mfa/webauthn/register/begin")) {
          return json({ challenge: "register-challenge" });
        }
        if (url.includes("/api/auth/mfa/webauthn/register/finish")) {
          return json({ id: "p1", name: "Passkey" });
        }
        if (url.includes("/api/auth/mfa/totp/enroll/begin")) {
          return json({ secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/x" });
        }
        if (url.includes("/api/auth/mfa/totp/enroll/finish")) {
          return json({ backup_codes: ["abcde-fghij"] });
        }
        return Promise.resolve(new Response("", { status: 404 }));
      };
      if (options.hold?.(method, url)) return held.then(respond);
      return respond();
    }),
  );
  return { calls, release: () => releaseHeld() };
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <ToastProvider>
          <AccountPage />
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe("AccountPage passkeys", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("disables every remove button while a passkey deletion is pending", async () => {
    stubApi({ passkeys: PASSKEYS });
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

describe("AccountPage factor re-authentication", () => {
  beforeEach(() => setToken("test-token"));
  afterEach(() => vi.unstubAllGlobals());

  it("asks for proof before registering a passkey and sends it only to the finish ceremony", async () => {
    const { calls } = stubApi();
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("button", { name: /add passkey/i }));
    expect(screen.getByText(/confirm your identity/i)).toBeInTheDocument();
    expect(
      calls.some((c) => c.url.includes("/register/begin")),
      "the registration ceremony must not start before proof",
    ).toBe(false);

    await user.type(screen.getByPlaceholderText("Enter your password"), "correct horse battery");
    await user.click(screen.getByRole("button", { name: /^confirm$/i }));

    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/register/finish") &&
            (c.body as { password?: string })?.password === "correct horse battery",
        ),
      ).toBe(true),
    );
    const begin = calls.find(
      (c) => c.method === "POST" && c.url.includes("/register/begin"),
    );
    expect(begin?.body).toEqual({});
  });

  it("asks for proof before enabling TOTP and sends it only with the finish request", async () => {
    const { calls } = stubApi();
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("button", { name: /^enable$/i }));
    expect(screen.getByText(/confirm your identity/i)).toBeInTheDocument();
    expect(
      calls.some((c) => c.url.includes("/totp/enroll/begin")),
      "TOTP enrollment must not start before proof",
    ).toBe(false);

    await user.type(screen.getByPlaceholderText("Enter your password"), "correct horse battery");
    await user.click(screen.getByRole("button", { name: /^confirm$/i }));
    await screen.findByText("JBSWY3DPEHPK3PXP");
    expect(
      calls.find((c) => c.method === "POST" && c.url.includes("/totp/enroll/begin"))?.body,
    ).toEqual({});

    await user.type(screen.getByLabelText(/6-digit code/i), "123456");
    await user.click(screen.getByRole("button", { name: /^enable$/i }));

    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/totp/enroll/finish") &&
            (c.body as { code?: string; password?: string })?.code === "123456" &&
            (c.body as { password?: string })?.password === "correct horse battery",
        ),
      ).toBe(true),
    );
  });

  it("sends the activation code intact at TOTP finish when the proof is a code", async () => {
    const { calls } = stubApi();
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("button", { name: /^enable$/i }));
    await user.type(
      screen.getByLabelText(/current authenticator code/i),
      "654321",
    );
    await user.click(screen.getByRole("button", { name: /^confirm$/i }));
    await screen.findByText("JBSWY3DPEHPK3PXP");

    expect(
      calls.find((c) => c.method === "POST" && c.url.includes("/totp/enroll/begin"))?.body,
    ).toEqual({});

    await user.type(screen.getByLabelText(/6-digit code/i), "123456");
    await user.click(screen.getByRole("button", { name: /^enable$/i }));

    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.url.includes("/totp/enroll/finish") &&
            (c.body as { code?: string })?.code === "123456",
        ),
      ).toBe(true),
    );
    const finish = calls.find(
      (c) => c.method === "POST" && c.url.includes("/totp/enroll/finish"),
    );
    expect(finish?.body).not.toHaveProperty("code", "654321");
  });

  it("refuses a second confirmation while a passkey registration is pending", async () => {
    const { calls, release } = stubApi({
      hold: (method, url) =>
        method === "POST" && url.includes("/api/auth/mfa/webauthn/register/begin"),
    });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("button", { name: /add passkey/i }));
    await user.type(screen.getByPlaceholderText("Enter your password"), "correct horse battery");
    const confirm = screen.getByRole("button", { name: /^confirm$/i });
    await user.click(confirm);

    await waitFor(() => expect(confirm).toBeDisabled());
    expect(screen.getByRole("button", { name: /add passkey/i })).toBeDisabled();

    // Even a forced submit (bypassing the disabled button) must be refused.
    fireEvent.submit(confirm.closest("form")!);

    release();

    await waitFor(() =>
      expect(
        calls.filter(
          (c) => c.method === "POST" && c.url.includes("/api/auth/mfa/webauthn/register/finish"),
        ),
      ).toHaveLength(1),
    );
    expect(
      calls.filter(
        (c) => c.method === "POST" && c.url.includes("/api/auth/mfa/webauthn/register/begin"),
      ),
    ).toHaveLength(1);
  });
});
