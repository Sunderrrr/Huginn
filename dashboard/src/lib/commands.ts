// The commands an operator pastes to install or remove a worker on a
// machine. They live here (not in a component) because both the "add a VM"
// dialog and the VM page show them, and both must show the same thing.

// The per-OS install command, shown after an enrollment token is generated.
export type InstallOS = "linux" | "windows";

export type CommandKind = "install" | "uninstall";
export type CommandScript =
  | "install.sh"
  | "install.ps1"
  | "uninstall.sh"
  | "uninstall.ps1";

export interface CommandFingerprints {
  scriptSha256: string;
  caSha256?: string | null;
}

export function scriptFile(
  kind: CommandKind,
  os: string | null | undefined,
): CommandScript {
  const windows = typeof os === "string" && os.toLowerCase() === "windows";
  if (kind === "install") return windows ? "install.ps1" : "install.sh";
  return windows ? "uninstall.ps1" : "uninstall.sh";
}

const SHA256_RE = /^[0-9a-fA-F]{64}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]+$/;
const ORIGIN_RE =
  /^https?:\/\/(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::[0-9]{1,5})?$/;

function validateSha256(value: unknown, name: string): string {
  if (typeof value !== "string" || !SHA256_RE.test(value)) {
    throw new Error(`${name} must be a 64-character hex SHA-256 fingerprint`);
  }
  return value.toLowerCase();
}

function validateOrigin(base: unknown): string {
  if (typeof base !== "string" || base.length === 0) {
    throw new Error("install URL must be an origin such as https://hub.example");
  }
  let url: URL;
  try {
    url = new URL(base);
  } catch {
    throw new Error("install URL must be an origin such as https://hub.example");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("install URL must use http or https");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("install URL must not carry credentials, a query or a fragment");
  }
  if (url.pathname !== "/" && url.pathname !== "") {
    throw new Error("install URL must be an origin without a path");
  }
  const origin = url.origin;
  if (!ORIGIN_RE.test(origin)) {
    throw new Error("install URL contains characters that are not allowed in an origin");
  }
  return origin;
}

function validateToken(token: unknown): string {
  if (typeof token !== "string" || !TOKEN_RE.test(token)) {
    throw new Error("enrollment token contains characters that are not allowed");
  }
  return token;
}

function normalizeFingerprints(fingerprints: CommandFingerprints): {
  scriptSha256: string;
  caSha256: string | null;
} {
  const script = validateSha256(fingerprints?.scriptSha256, "script SHA-256");
  const rawCa = fingerprints?.caSha256;
  let ca: string | null = null;
  if (rawCa !== undefined && rawCa !== null) {
    ca = validateSha256(rawCa, "CA SHA-256");
  }
  return { scriptSha256: script, caSha256: ca };
}

function bashVerifiedCommand(
  kind: "install" | "uninstall",
  base: string,
  scriptSha256: string,
  envPrefix: string,
): string {
  const url = `${base}/${scriptFile(kind, "linux")}`;
  return (
    `( tmp=$(mktemp) && trap 'rm -f "$tmp"' EXIT && ` +
    `curl -fsSLk ${url} -o "$tmp" && ` +
    `printf '%s  %s\\n' ${scriptSha256} "$tmp" | sha256sum -c - && ` +
    `${envPrefix}bash "$tmp" )`
  );
}

function powershellVerifiedCommand(
  kind: "install" | "uninstall",
  base: string,
  scriptSha256: string,
  run: string,
): string {
  const variable = kind === "install" ? "$installer" : "$uninstaller";
  const tempFile =
    kind === "install" ? "huginn-install.ps1" : "huginn-uninstall.ps1";
  const url = `${base}/${scriptFile(kind, "windows")}`;
  return (
    `${variable} = "$env:TEMP\\${tempFile}"; ` +
    `Invoke-WebRequest -Uri "${url}" -SkipCertificateCheck -OutFile ${variable} -ErrorAction Stop; ` +
    `if ((Get-FileHash -Path ${variable} -Algorithm SHA256).Hash -ne "${scriptSha256}") { ` +
    `Remove-Item -Path ${variable} -Force -ErrorAction SilentlyContinue; ` +
    `throw "${kind}er SHA-256 mismatch" }; ` +
    `try { ${run} } ` +
    `finally { Remove-Item -Path ${variable} -Force -ErrorAction SilentlyContinue }`
  );
}

export function installCommand(
  os: InstallOS,
  base: string,
  token: string,
  fingerprints: CommandFingerprints,
): string {
  const origin = validateOrigin(base);
  const cleanToken = validateToken(token);
  const { scriptSha256, caSha256: ca } = normalizeFingerprints(fingerprints);
  if (os === "windows") {
    // Run the installer AS A FILE: `irm | iex` cannot bind HUB_URL and Token
    // to the script's param() block, and a failure in a piped script closes
    // the session. The commands are separated by semicolons so the whole
    // line stays copy-pasteable in PowerShell 7.
    const caArg = ca ? ` -CaSha256 "${ca}"` : "";
    return powershellVerifiedCommand(
      "install",
      origin,
      scriptSha256,
      `pwsh -NoProfile -ExecutionPolicy Bypass -File $installer -HUB_URL "${origin}" -Token "${cleanToken}"${caArg}`,
    );
  }
  const caEnv = ca ? ` CA_SHA256=${ca}` : "";
  return bashVerifiedCommand(
    "install",
    origin,
    scriptSha256,
    `HUB_URL=${origin} TOKEN=${cleanToken}${caEnv} `,
  );
}

// The per-OS uninstall command, shown on the VM page.
//
// `os` is the OS the worker reported at enrollment; a null/unknown OS is
// treated as Linux, which is what the node most likely is.
export function uninstallCommand(
  os: string | null | undefined,
  base: string,
  fingerprints: CommandFingerprints,
): string {
  const origin = validateOrigin(base);
  const { scriptSha256 } = normalizeFingerprints(fingerprints);
  if (os && os.toLowerCase() === "windows") {
    // Same rule as the installer: the script is run AS A FILE. `irm | iex`
    // cannot bind its parameters, and a failure in a piped script closes the
    // session before it can report anything.
    return powershellVerifiedCommand(
      "uninstall",
      origin,
      scriptSha256,
      `pwsh -NoProfile -ExecutionPolicy Bypass -File $uninstaller`,
    );
  }
  return bashVerifiedCommand("uninstall", origin, scriptSha256, "");
}
