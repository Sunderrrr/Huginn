import { afterEach, describe, expect, it, vi } from "vitest";
import { scriptFile } from "./commands";
import { fetchCommandPins } from "./commandPins";

const SHA_ABC =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const TEST_CA_PEM =
  "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;

function stubFetch(handler: Handler) {
  const calls: { url: string; init?: RequestInit }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, init });
      return Promise.resolve(handler(url, init));
    }),
  );
  return calls;
}

function ok(body: string, contentType = "text/plain"): Response {
  return new Response(body, {
    status: 200,
    headers: { "Content-Type": contentType },
  });
}

describe("scriptFile", () => {
  it("picks the script for the OS and action", () => {
    expect(scriptFile("install", "linux")).toBe("install.sh");
    expect(scriptFile("install", "windows")).toBe("install.ps1");
    expect(scriptFile("uninstall", "linux")).toBe("uninstall.sh");
    expect(scriptFile("uninstall", "Windows")).toBe("uninstall.ps1");
    expect(scriptFile("uninstall", null)).toBe("uninstall.sh");
  });
});

describe("fetchCommandPins", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("hashes the raw script and the CA certificate in DER form, from the same origin", async () => {
    const calls = stubFetch((url) => {
      if (url === "/install.sh") return ok("abc", "text/x-shellscript");
      if (url === "/caddy-root.crt") return ok(TEST_CA_PEM, "application/x-pem-file");
      return new Response("", { status: 404 });
    });

    const pins = await fetchCommandPins("install.sh");

    expect(pins).toEqual({ scriptSha256: SHA_ABC, caSha256: SHA_ABC });
    // Same origin, relative paths, and never the enrollment token.
    expect(calls.map((c) => c.url)).toEqual(["/install.sh", "/caddy-root.crt"]);
    for (const call of calls) {
      expect(call.url).not.toContain("token");
      expect(call.init?.credentials).toBe("same-origin");
    }
  });

  it("omits the CA fingerprint when /caddy-root.crt is absent (public certificate)", async () => {
    stubFetch((url) => {
      if (url === "/install.sh") return ok("abc", "text/x-shellscript");
      if (url === "/caddy-root.crt") return new Response("not found", { status: 404 });
      return new Response("", { status: 404 });
    });

    await expect(fetchCommandPins("install.sh")).resolves.toEqual({
      scriptSha256: SHA_ABC,
      caSha256: null,
    });
  });

  it("rejects an HTML SPA response instead of hashing it as a script", async () => {
    stubFetch((url) => {
      if (url === "/install.ps1") {
        return ok("<!doctype html><html><body>app</body></html>", "text/html");
      }
      return ok(TEST_CA_PEM, "application/x-pem-file");
    });

    await expect(fetchCommandPins("install.ps1")).rejects.toThrow(/HTML|SPA/i);
  });

  it("rejects an HTML SPA response even when the content type is missing", async () => {
    stubFetch(() => ok("<html><body>app</body></html>"));

    await expect(fetchCommandPins("install.sh")).rejects.toThrow(/HTML|SPA/i);
  });

  it("rejects a 500 on the script", async () => {
    stubFetch(() => new Response("boom", { status: 500 }));

    await expect(fetchCommandPins("install.sh")).rejects.toThrow(/500/);
  });

  it("rejects a 500 on the CA instead of silently omitting CA_SHA256", async () => {
    stubFetch((url) => {
      if (url === "/install.sh") return ok("abc", "text/x-shellscript");
      if (url === "/caddy-root.crt") return new Response("boom", { status: 500 });
      return new Response("", { status: 404 });
    });

    await expect(fetchCommandPins("install.sh")).rejects.toThrow(
      /caddy-root\.crt.*500|500.*caddy-root\.crt/,
    );
  });

  it("rejects a malformed CA certificate", async () => {
    stubFetch((url) => {
      if (url === "/install.sh") return ok("abc", "text/x-shellscript");
      if (url === "/caddy-root.crt") return ok("not a certificate");
      return new Response("", { status: 404 });
    });

    await expect(fetchCommandPins("install.sh")).rejects.toThrow(/PEM|certificate/i);
  });

  it("refuses to hash when crypto.subtle is unavailable", async () => {
    const calls = stubFetch(() => ok("abc"));
    vi.stubGlobal("crypto", {});

    await expect(fetchCommandPins("install.sh")).rejects.toThrow(/subtle/i);
    expect(calls).toHaveLength(0);
  });
});
