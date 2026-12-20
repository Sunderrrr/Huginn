import { useEffect, useState } from "react";
import type { CommandFingerprints, CommandScript } from "./commands";

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.digest !== "function") {
    throw new Error(
      "crypto.subtle is unavailable; refusing to build an unverified command",
    );
  }
  return subtle;
}

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

export async function sha256Hex(
  data: Uint8Array | ArrayBuffer,
): Promise<string> {
  const subtle = getSubtle();
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const digest = await subtle.digest("SHA-256", bytes as BufferSource);
  return toHex(digest);
}

export async function pemCertificateDerSha256(pem: string): Promise<string> {
  const begins = (pem.match(/-----BEGIN CERTIFICATE-----/g) ?? []).length;
  const ends = (pem.match(/-----END CERTIFICATE-----/g) ?? []).length;
  if (begins !== 1 || ends !== 1) {
    throw new Error("the hub CA must contain exactly one PEM certificate");
  }
  const match = pem.match(
    /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/,
  );
  if (!match) throw new Error("the hub CA is not a PEM certificate");
  const body = match[1].replace(/\s+/g, "");
  if (!body || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) {
    throw new Error("the hub CA is not valid base64 PEM");
  }
  let binary: string;
  try {
    binary = atob(body);
  } catch {
    throw new Error("the hub CA is not valid base64 PEM");
  }
  if (binary.length === 0) {
    throw new Error("the hub CA is empty");
  }
  const der = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) der[i] = binary.charCodeAt(i);
  return sha256Hex(der);
}

async function readChecked(
  response: Response,
  label: string,
): Promise<Uint8Array> {
  if (!response.ok) {
    throw new Error(
      `${label} returned ${response.status} ${response.statusText}`.trim(),
    );
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (/text\/html/i.test(contentType)) {
    throw new Error(
      `${label} returned an HTML page (SPA fallback) instead of the file`,
    );
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length === 0) {
    throw new Error(`${label} returned an empty body`);
  }
  const head = new TextDecoder()
    .decode(bytes.slice(0, 512))
    .trimStart()
    .toLowerCase();
  if (head.startsWith("<!doctype html") || head.startsWith("<html")) {
    throw new Error(
      `${label} returned an HTML page (SPA fallback) instead of the file`,
    );
  }
  return bytes;
}

export async function fetchCommandPins(
  file: CommandScript,
  signal?: AbortSignal,
): Promise<CommandFingerprints> {
  getSubtle();
  const scriptPath = `/${file}`;
  const scriptLabel = file.startsWith("install")
    ? "the installer script"
    : "the uninstaller script";
  const scriptResponse = await fetch(scriptPath, {
    signal,
    credentials: "same-origin",
  });
  const scriptBytes = await readChecked(scriptResponse, scriptLabel);
  const scriptSha256 = await sha256Hex(scriptBytes);

  const caResponse = await fetch("/caddy-root.crt", {
    signal,
    credentials: "same-origin",
  });
  if (caResponse.status === 404) {
    return { scriptSha256, caSha256: null };
  }
  const caBytes = await readChecked(caResponse, "the hub CA /caddy-root.crt");
  const caPem = new TextDecoder().decode(caBytes);
  const caSha256 = await pemCertificateDerSha256(caPem);
  return { scriptSha256, caSha256 };
}

export interface CommandPinsState {
  pins: CommandFingerprints | null;
  error: string | null;
  loading: boolean;
}

export function useCommandPins(
  active: boolean,
  file: CommandScript | null,
): CommandPinsState {
  const [state, setState] = useState<{
    file: CommandScript | null;
    pins: CommandFingerprints | null;
    error: string | null;
    loading: boolean;
  }>({ file: null, pins: null, error: null, loading: false });

  useEffect(() => {
    if (!active || !file) {
      setState({ file: null, pins: null, error: null, loading: false });
      return;
    }
    const controller = new AbortController();
    let alive = true;
    setState({ file, pins: null, error: null, loading: true });
    fetchCommandPins(file, controller.signal)
      .then((pins) => {
        if (!alive) return;
        setState({ file, pins, error: null, loading: false });
      })
      .catch((err: unknown) => {
        if (!alive || controller.signal.aborted) return;
        setState({
          file,
          pins: null,
          error: err instanceof Error ? err.message : String(err),
          loading: false,
        });
      });
    return () => {
      alive = false;
      controller.abort();
    };
  }, [active, file]);

  if (!active || !file || state.file !== file) {
    return { pins: null, error: null, loading: Boolean(active && file) };
  }
  return { pins: state.pins, error: state.error, loading: state.loading };
}
