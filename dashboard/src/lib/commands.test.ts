import { describe, expect, it } from "vitest";
import {
  installCommand,
  uninstallCommand,
  type CommandFingerprints,
} from "./commands";

const SCRIPT_SHA = "a".repeat(64);
const CA_SHA = "b".repeat(64);
const BASE = "https://hub.example";

describe("installCommand", () => {
  it("gives the verified PowerShell installer for a Windows node with a private CA", () => {
    expect(
      installCommand("windows", BASE, "tok", {
        scriptSha256: SCRIPT_SHA,
        caSha256: CA_SHA,
      }),
    ).toBe(
      `$installer = "$env:TEMP\\huginn-install.ps1"; ` +
        `Invoke-WebRequest -Uri "https://hub.example/install.ps1" -SkipCertificateCheck -OutFile $installer -ErrorAction Stop; ` +
        `if ((Get-FileHash -Path $installer -Algorithm SHA256).Hash -ne "${SCRIPT_SHA}") { ` +
        `Remove-Item -Path $installer -Force -ErrorAction SilentlyContinue; throw "installer SHA-256 mismatch" }; ` +
        `try { pwsh -NoProfile -ExecutionPolicy Bypass -File $installer ` +
        `-HUB_URL "https://hub.example" -Token "tok" -CaSha256 "${CA_SHA}" } ` +
        `finally { Remove-Item -Path $installer -Force -ErrorAction SilentlyContinue }`,
    );
  });

  it("gives the verified PowerShell installer for a Windows node without a CA", () => {
    const cmd = installCommand("windows", BASE, "tok", {
      scriptSha256: SCRIPT_SHA,
      caSha256: null,
    });
    expect(cmd).toContain(
      `Invoke-WebRequest -Uri "https://hub.example/install.ps1" -SkipCertificateCheck -OutFile $installer`,
    );
    expect(cmd).toContain(
      `if ((Get-FileHash -Path $installer -Algorithm SHA256).Hash -ne "${SCRIPT_SHA}")`,
    );
    expect(cmd).toContain(
      `-File $installer -HUB_URL "https://hub.example" -Token "tok" }`,
    );
    expect(cmd).not.toContain("-CaSha256");
    expect(cmd).not.toContain("| iex");
    expect(cmd).not.toContain("Invoke-Expression");
  });

  it("gives the verified bash installer for a Linux node with a private CA", () => {
    expect(
      installCommand("linux", BASE, "tok", {
        scriptSha256: SCRIPT_SHA,
        caSha256: CA_SHA,
      }),
    ).toBe(
      `( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && ` +
        `curl -fsSLk https://hub.example/install.sh -o "$tmp" && ` +
        `printf '%s  %s\\n' ${SCRIPT_SHA} "$tmp" | sha256sum -c - && ` +
        `HUB_URL=https://hub.example TOKEN=tok CA_SHA256=${CA_SHA} bash "$tmp" )`,
    );
  });

  it("gives the verified bash installer for a Linux node without a CA", () => {
    const cmd = installCommand("linux", BASE, "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(cmd).toContain(`curl -fsSLk https://hub.example/install.sh -o "$tmp"`);
    expect(cmd).toContain(`printf '%s  %s\\n' ${SCRIPT_SHA} "$tmp" | sha256sum -c -`);
    expect(cmd).toContain(`HUB_URL=https://hub.example TOKEN=tok bash "$tmp"`);
    expect(cmd).not.toContain("CA_SHA256");
    expect(cmd).not.toContain("| HUB_URL");
  });

  it("keeps the Linux command on one line and removes the temporary file", () => {
    const cmd = installCommand("linux", BASE, "tok", {
      scriptSha256: SCRIPT_SHA,
      caSha256: CA_SHA,
    });
    expect(cmd).not.toContain("\n");
    expect(cmd).toContain(`trap 'rm -f "$tmp"' EXIT`);
  });

  it("refuses a malformed script fingerprint", () => {
    expect(() =>
      installCommand("linux", BASE, "tok", { scriptSha256: "abc" }),
    ).toThrow(/SHA-256|64/);
    expect(() =>
      installCommand("windows", BASE, "tok", {
        scriptSha256: "z".repeat(64),
      }),
    ).toThrow(/SHA-256|64/);
  });

  it("refuses a malformed CA fingerprint", () => {
    expect(() =>
      installCommand("linux", BASE, "tok", {
        scriptSha256: SCRIPT_SHA,
        caSha256: "not-a-sha256",
      }),
    ).toThrow(/SHA-256|64/);
    expect(() =>
      installCommand("windows", BASE, "tok", {
        scriptSha256: SCRIPT_SHA,
        caSha256: "a".repeat(63),
      }),
    ).toThrow(/SHA-256|64/);
  });

  it("accepts only canonical fingerprint fields", () => {
    for (const fingerprints of [
      SCRIPT_SHA,
      { scriptSha: SCRIPT_SHA },
      { scriptHash: SCRIPT_SHA },
      { script: SCRIPT_SHA },
    ]) {
      expect(() =>
        installCommand(
          "linux",
          BASE,
          "tok",
          fingerprints as unknown as CommandFingerprints,
        ),
      ).toThrow(/SHA-256|64/);
    }
    for (const caAlias of ["caSha", "caHash", "ca"]) {
      const cmd = installCommand("linux", BASE, "tok", {
        scriptSha256: SCRIPT_SHA,
        [caAlias]: CA_SHA,
      } as unknown as CommandFingerprints);
      expect(cmd).not.toContain("CA_SHA256");
    }
  });

  it("refuses an origin containing a shell character", () => {
    for (const base of [
      "https://hub.example;id",
      "https://hub.example$(id)",
      "https://hub.example/a;b",
      "https://user@hub.example",
    ]) {
      expect(() =>
        installCommand("linux", base, "tok", { scriptSha256: SCRIPT_SHA }),
      ).toThrow();
    }
  });

  it.each([
    "https://example.com/huginn",
    "https://example.com/huginn/",
  ])("accepts a safe base URL path (%s) for Linux and Windows", (base) => {
    const linux = installCommand("linux", base, "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(linux).toContain(
      `curl -fsSLk https://example.com/huginn/install.sh -o "$tmp"`,
    );
    expect(linux).toContain("HUB_URL=https://example.com/huginn TOKEN=tok");
    expect(linux).not.toContain("/huginn//");

    const windows = installCommand("windows", base, "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(windows).toContain(
      `Invoke-WebRequest -Uri "https://example.com/huginn/install.ps1"`,
    );
    expect(windows).toContain(`-HUB_URL "https://example.com/huginn" -Token "tok"`);
    expect(windows).not.toContain("/huginn//");
  });

  it("refuses an unsafe base URL path", () => {
    for (const path of [
      "/a/../b",
      "/a//b",
      "/%2e%2e",
      "/a;b",
      "/$(id)",
      "/a b",
      '/a"b',
    ]) {
      expect(() =>
        installCommand("linux", `https://example.com${path}`, "tok", {
          scriptSha256: SCRIPT_SHA,
        }),
      ).toThrow(/base URL/i);
    }
  });

  it("refuses credentials, a query or a fragment in a base URL", () => {
    for (const base of [
      "https://user:pass@example.com/huginn",
      "https://example.com/huginn?x=1",
      "https://example.com/huginn#frag",
    ]) {
      expect(() =>
        installCommand("linux", base, "tok", { scriptSha256: SCRIPT_SHA }),
      ).toThrow(/base URL/i);
    }
  });

  it("trims surrounding whitespace before building the command", () => {
    const linux = installCommand("linux", "  https://hub.example  ", "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(linux).not.toContain("\n");
    expect(linux).toContain(
      `curl -fsSLk https://hub.example/install.sh -o "$tmp"`,
    );
    expect(linux).toContain("HUB_URL=https://hub.example TOKEN=tok");
    expect(linux).not.toContain("  https://hub.example");
    expect(linux).not.toContain("https://hub.example  ");

    const windows = installCommand("windows", "  https://hub.example  ", "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(windows).not.toContain("\n");
    expect(windows).toContain(
      `Invoke-WebRequest -Uri "https://hub.example/install.ps1"`,
    );
    expect(windows).toContain(`-HUB_URL "https://hub.example" -Token "tok"`);
    expect(windows).not.toContain("  https://hub.example");
    expect(windows).not.toContain("https://hub.example  ");
  });

  it("trims a trailing newline and keeps the base URL path", () => {
    const linux = installCommand("linux", "https://hub.example/huginn\n", "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(linux).not.toContain("\n");
    expect(linux).toContain(
      `curl -fsSLk https://hub.example/huginn/install.sh -o "$tmp"`,
    );
    expect(linux).toContain("HUB_URL=https://hub.example/huginn TOKEN=tok");

    const windows = installCommand(
      "windows",
      "https://hub.example/huginn\n",
      "tok",
      { scriptSha256: SCRIPT_SHA },
    );
    expect(windows).not.toContain("\n");
    expect(windows).toContain(
      `Invoke-WebRequest -Uri "https://hub.example/huginn/install.ps1"`,
    );
    expect(windows).toContain(
      `-HUB_URL "https://hub.example/huginn" -Token "tok"`,
    );
  });

  it("accepts an internationalized domain name using its punycode origin", () => {
    const base = "https://münchen.example/huginn";
    const linux = installCommand("linux", base, "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(linux).toContain(
      `curl -fsSLk https://xn--mnchen-3ya.example/huginn/install.sh -o "$tmp"`,
    );
    expect(linux).toContain(
      "HUB_URL=https://xn--mnchen-3ya.example/huginn TOKEN=tok",
    );
    expect(linux).not.toContain("münchen");

    const windows = installCommand("windows", base, "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(windows).toContain(
      `Invoke-WebRequest -Uri "https://xn--mnchen-3ya.example/huginn/install.ps1"`,
    );
    expect(windows).toContain(
      `-HUB_URL "https://xn--mnchen-3ya.example/huginn" -Token "tok"`,
    );
    expect(windows).not.toContain("münchen");
  });

  it("accepts an underscore in the host for Linux and Windows", () => {
    const base = "https://huginn_hub:8443";
    const linux = installCommand("linux", base, "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(linux).toContain(`curl -fsSLk ${base}/install.sh -o "$tmp"`);
    expect(linux).toContain(`HUB_URL=${base} TOKEN=tok`);

    const windows = installCommand("windows", base, "tok", {
      scriptSha256: SCRIPT_SHA,
    });
    expect(windows).toContain(`Invoke-WebRequest -Uri "${base}/install.ps1"`);
    expect(windows).toContain(`-HUB_URL "${base}" -Token "tok"`);
  });

  it("refuses base URLs with embedded whitespace, a missing authority or a backslash", () => {
    for (const base of [
      "https://hub.example\\evil",
      "https:hub.example",
      "   ",
      "https://hub.example/a\nb",
      "https://hub.ex\tample",
    ]) {
      expect(() =>
        installCommand("linux", base, "tok", { scriptSha256: SCRIPT_SHA }),
      ).toThrow(/base URL/i);
    }
  });

  it("refuses a token containing a shell character", () => {
    for (const token of ["tok;id", "tok$(id)", "tok'`id`'", "tok with space"]) {
      expect(() =>
        installCommand("linux", BASE, token, { scriptSha256: SCRIPT_SHA }),
      ).toThrow();
    }
  });
});

describe("uninstallCommand", () => {
  it("gives the verified PowerShell uninstaller for a Windows node", () => {
    expect(
      uninstallCommand("windows", BASE, { scriptSha256: SCRIPT_SHA }),
    ).toBe(
      `$uninstaller = "$env:TEMP\\huginn-uninstall.ps1"; ` +
        `Invoke-WebRequest -Uri "https://hub.example/uninstall.ps1" -SkipCertificateCheck -OutFile $uninstaller -ErrorAction Stop; ` +
        `if ((Get-FileHash -Path $uninstaller -Algorithm SHA256).Hash -ne "${SCRIPT_SHA}") { ` +
        `Remove-Item -Path $uninstaller -Force -ErrorAction SilentlyContinue; throw "uninstaller SHA-256 mismatch" }; ` +
        `try { pwsh -NoProfile -ExecutionPolicy Bypass -File $uninstaller } ` +
        `finally { Remove-Item -Path $uninstaller -Force -ErrorAction SilentlyContinue }`,
    );
  });

  it("gives the verified bash uninstaller for a Linux node", () => {
    expect(
      uninstallCommand("linux", BASE, { scriptSha256: SCRIPT_SHA }),
    ).toBe(
      `( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && ` +
        `curl -fsSLk https://hub.example/uninstall.sh -o "$tmp" && ` +
        `printf '%s  %s\\n' ${SCRIPT_SHA} "$tmp" | sha256sum -c - && ` +
        `bash "$tmp" )`,
    );
  });

  it("falls back to the bash uninstaller when the OS is unknown", () => {
    expect(
      uninstallCommand(null, BASE, { scriptSha256: SCRIPT_SHA }),
    ).toContain("uninstall.sh");
    expect(
      uninstallCommand(undefined, BASE, { scriptSha256: SCRIPT_SHA }),
    ).toContain("uninstall.sh");
  });

  it("is not confused by the case of the reported OS", () => {
    expect(
      uninstallCommand("Windows", BASE, { scriptSha256: SCRIPT_SHA }),
    ).toContain("uninstall.ps1");
  });

  it("refuses a malformed fingerprint, origin or shell character", () => {
    expect(() =>
      uninstallCommand("linux", BASE, { scriptSha256: "not-hex" }),
    ).toThrow(/SHA-256|64/);
    expect(() =>
      uninstallCommand("linux", "https://hub.example;id", {
        scriptSha256: SCRIPT_SHA,
      }),
    ).toThrow();
    expect(() =>
      uninstallCommand("windows", BASE, { scriptSha256: "abc" }),
    ).toThrow();
  });
});
