// Minimal typed fetch wrapper around the hub REST API. The bearer token is held
// in module state and injected on every request.

// In production the SPA is served behind the same reverse proxy that routes
// /api and /mcp, so default to same-origin (relative) requests — that works no
// matter which hostname or upstream proxy (e.g. an SSO forward-auth) the
// dashboard is reached through, and stays within the CSP `connect-src 'self'`.
// Only fall back to the local hub in dev, where vite serves on another port.
const RAW = (import.meta.env.VITE_HUB_URL as string | undefined)?.replace(/\/$/, "");
const HUB_URL: string =
  RAW !== undefined && RAW !== "" ? RAW : import.meta.env.DEV ? "http://localhost:8000" : "";

const TOKEN_KEY = "huginn.token";
const SESSION_EXPIRED_KEY = "huginn.sessionExpired";

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export function hasSessionExpired(): boolean {
  try {
    return sessionStorage.getItem(SESSION_EXPIRED_KEY) === "1";
  } catch {
    return false;
  }
}

export function expireSession(): void {
  setToken(null);
  try {
    sessionStorage.setItem(SESSION_EXPIRED_KEY, "1");
  } catch {
    /* ignore — storage disabled */
  }
  if (unauthorizedHandler) unauthorizedHandler();
  else {
    try {
      window.location.href = "/login";
    } catch {
      /* ignore */
    }
  }
}

// The bearer token lives in module state and is mirrored in `sessionStorage`:
// tab-scoped and dropped when the tab closes, so a reload keeps the session
// without leaving a long-lived credential on the machine.
//
// `localStorage` is deliberately NOT used: it is shared by every tab of the
// origin and survives the browser session, so any script injected in the
// origin (or a later local attacker) could reuse the token long after the
// user closed the browser. The remaining exposure — script access to the
// token — can only be removed by the hub issuing an httpOnly, SameSite
// cookie session instead of a bearer token.
function readStoredToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null; // storage disabled (private mode, blocked cookies)
  }
}

function writeStoredToken(value: string | null): void {
  try {
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore — the in-memory token still works for this tab */
  }
}

let token: string | null = readStoredToken();

// Remove the OIDC one-time code from the URL immediately, before any request.
function takeOidcCodeFromUrl(): string | null {
  if (typeof window === "undefined") return null;
  const url = new URL(window.location.href);
  const code = url.searchParams.get("code");
  if (!code) return null;
  url.searchParams.delete("code");
  history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
  return code;
}

let pendingOidcExchange: Promise<void> | null = null;

export function setToken(value: string | null): void {
  token = value;
  writeStoredToken(value);
  try {
    sessionStorage.removeItem(SESSION_EXPIRED_KEY);
  } catch {
    /* ignore — storage disabled */
  }
}

export function getToken(): string | null {
  return token;
}

// Expire the session only if the token the server rejected is still the current
// one; an older in-flight request must not clear a newer login.
export function expireSessionFor(sentToken: string | null): boolean {
  if (sentToken === null || getToken() !== sentToken) return false;
  expireSession();
  return true;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function exchangeOidcCode(code: string): Promise<void> {
  const resp = await fetch(`${HUB_URL}/api/auth/oidc/exchange`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  if (!resp.ok) {
    let detail = `${resp.status} ${resp.statusText}`;
    try {
      const data = await resp.json();
      if (data?.detail) detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch {
      /* ignore */
    }
    throw new ApiError(resp.status, detail);
  }
  const data = (await resp.json()) as { access_token: string };
  setToken(data.access_token);
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (pendingOidcExchange) await pendingOidcExchange;
  const sentToken = token;
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (sentToken) headers["Authorization"] = `Bearer ${sentToken}`;

  const resp = await fetch(`${HUB_URL}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (resp.status === 401) {
    expireSessionFor(sentToken);
  }
  if (!resp.ok) {
    let detail = `${resp.status} ${resp.statusText}`;
    try {
      const data = await resp.json();
      if (data?.detail) detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch {
      /* ignore */
    }
    throw new ApiError(resp.status, detail);
  }
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

// Like post(), but authenticates with a one-off token (e.g. an MFA challenge
// token) instead of the stored session token, and never clears the stored
// token on a 401 — used for the two-step login exchange.
async function postWithToken<T>(path: string, body: unknown, oneOffToken: string): Promise<T> {
  const resp = await fetch(`${HUB_URL}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${oneOffToken}` },
    body: JSON.stringify(body ?? {}),
  });
  if (!resp.ok) {
    let detail = `${resp.status} ${resp.statusText}`;
    try {
      const data = await resp.json();
      if (data?.detail) detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch {
      /* ignore */
    }
    throw new ApiError(resp.status, detail);
  }
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

export const api = {
  hubUrl: HUB_URL,
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
  postWithToken,
};

const initialOidcCode = takeOidcCodeFromUrl();
if (initialOidcCode) {
  pendingOidcExchange = exchangeOidcCode(initialOidcCode).catch(() => {
    // The code is gone from the URL either way; the user stays signed out.
  });
}
