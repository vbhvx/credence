/**
 * Console API client. The access token lives in memory only; the refresh token is an HttpOnly,
 * SameSite=Strict cookie the page can never read. A 401 triggers one silent refresh and a retry.
 */
let access: string | null = null;

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public requestId?: string) {
    super(message);
  }
}

export function setAccess(t: string | null) {
  access = t;
}

/**
 * Single-flight: reuse detection is strict (a second use of a spent refresh token revokes the
 * session), so parallel 401s and React StrictMode's double effects must share one refresh.
 */
let inflight: Promise<boolean> | null = null;
export function refreshSession(): Promise<boolean> {
  inflight ??= doRefresh().finally(() => {
    inflight = null;
  });
  return inflight;
}

async function doRefresh(): Promise<boolean> {
  const r = await fetch("/v1/auth/refresh", { method: "POST", headers: { "content-type": "application/json", "x-csrf": "1" }, body: "{}", credentials: "same-origin" });
  if (!r.ok) {
    access = null;
    return false;
  }
  access = (await r.json()).accessToken;
  return true;
}

export async function api<T = any>(path: string, init: { method?: string; body?: unknown } = {}, retry = true): Promise<T> { // eslint-disable-line @typescript-eslint/no-explicit-any
  const headers: Record<string, string> = {};
  if (access) headers.authorization = `Bearer ${access}`;
  if (init.body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(path, { method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body), credentials: "same-origin" });
  if (r.status === 401 && retry && !path.startsWith("/v1/auth/")) {
    if (await refreshSession()) return api<T>(path, init, false);
  }
  if (r.status === 204) return undefined as T;
  const text = await r.text();
  const body = text ? JSON.parse(text) : null;
  if (!r.ok) throw new ApiError(r.status, body?.error?.code ?? "ERROR", body?.error?.message ?? r.statusText, body?.error?.requestId);
  return body as T;
}

export function fmtTime(v: string | null | undefined): string {
  if (!v) return "–";
  const d = new Date(v);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function ago(v: string | null | undefined): string {
  if (!v) return "never";
  const s = Math.round((Date.now() - new Date(v).getTime()) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
