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
  /^https?:\/\/(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_](?:[A-Za-z0-9._-]*[A-Za-z0-9_])?)(?::[0-9]{1,5})?$/;
const BASE_URL_RE = /^https?:\/\/[^/\\?#@\s]+(\/.*)?$/i;
const PATH_SEGMENT_RE = /^[A-Za-z0-9._~-]+$/;

function validateSha256(value: unknown, name: string): string {
  if (typeof value !== "string" || !SHA256_RE.test(value)) {
    throw new Error(`${name} must be a 64-character hex SHA-256 fingerprint`);
  }
  return value.toLowerCase();
}

function validateBaseUrl(base: unknown): string {
  if (typeof base !== "string") {
    throw new Error("install base URL must be a URL such as https://hub.example");
  }
  const value = base.trim();
  if (value.length === 0) {
    throw new Error("install base URL must be a URL such as https://hub.example");
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("install base URL must be a URL such as https://hub.example");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("install base URL must use http or https");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("install base URL must not carry credentials, a query or a fragment");
  }
  const match = BASE_URL_RE.exec(value);
  if (!match) {
    throw new Error("install base URL contains characters that are not allowed");
  }
  const origin = url.origin;
  if (!ORIGIN_RE.test(origin)) {
    throw new Error("install base URL contains characters that are not allowed in the host");
  }
  const rawPath = match[1] ?? "";
  if (rawPath === "" || rawPath === "/") {
    return origin;
  }
  const path = rawPath.endsWith("/") ? rawPath.slice(0, -1) : rawPath;
  const segments = path.slice(1).split("/");
  if (
    segments.some(
      (segment) =>
        segment === "" ||
        segment === "." ||
        segment === ".." ||
        !PATH_SEGMENT_RE.test(segment),
    )
  ) {
    throw new Error("install base URL path contains characters that are not allowed");
  }
  return `${origin}${path}`;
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
  const baseUrl = validateBaseUrl(base);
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
      baseUrl,
      scriptSha256,
      `pwsh -NoProfile -ExecutionPolicy Bypass -File $installer -HUB_URL "${baseUrl}" -Token "${cleanToken}"${caArg}`,
    );
  }
  const caEnv = ca ? ` CA_SHA256=${ca}` : "";
  return bashVerifiedCommand(
    "install",
    baseUrl,
    scriptSha256,
    `HUB_URL=${baseUrl} TOKEN=${cleanToken}${caEnv} `,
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
  const baseUrl = validateBaseUrl(base);
  const { scriptSha256 } = normalizeFingerprints(fingerprints);
  if (os && os.toLowerCase() === "windows") {
    // Same rule as the installer: the script is run AS A FILE. `irm | iex`
    // cannot bind its parameters, and a failure in a piped script closes the
    // session before it can report anything.
    return powershellVerifiedCommand(
      "uninstall",
      baseUrl,
      scriptSha256,
      `pwsh -NoProfile -ExecutionPolicy Bypass -File $uninstaller`,
    );
  }
  return bashVerifiedCommand("uninstall", baseUrl, scriptSha256, "");
}
