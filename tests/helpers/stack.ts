/**
 * Boots the real services on ephemeral ports: Credence (as credence_app), the echo upstream, and
 * Portico (as portico_app) with a route table pointing at both.
 */
import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import pg from "pg";
import { Agent, fetch as ufetch } from "undici";
import { buildCredence, type CredenceApp } from "../../src/credence/app.js";
import { defaultThrottle, type CredenceConfig } from "../../src/credence/config.js";
import { buildPortico, type PorticoApp } from "../../src/portico/app.js";
import type { PorticoConfig, RouteConfig } from "../../src/portico/config.js";
import { buildEcho } from "../../src/upstream/echo.js";
import type { FastifyInstance } from "fastify";
import { ADMIN_URL, APP_URL, OWNER_URL, PORTICO_URL } from "./env.js";

// Fixed per test database: signing keys persist across test files, so every file must share the KEK.
export const KEK = crypto.createHash("sha256").update("credence-test-kek").digest();
export const GATEWAY_SECRET = crypto.randomBytes(32).toString("hex");

export function credenceConfig(over: Partial<CredenceConfig> = {}): CredenceConfig {
  const t = defaultThrottle();
  return {
    databaseUrl: APP_URL,
    kek: KEK,
    issuer: "http://credence.test",
    audience: ["credence", "portico"],
    selfAudience: "credence",
    accessTtlSeconds: 300,
    refreshTtlSeconds: 14 * 86400,
    sessionTtlSeconds: 30 * 86400,
    cookieSecure: false,
    gatewaySecret: GATEWAY_SECRET,
    // Tests log in many times from 127.0.0.1; the throttle itself is tested with low limits.
    throttle: {
      loginPerIp: { ...t.loginPerIp, limit: 100_000 },
      loginPerAccount: { ...t.loginPerAccount, limit: 100_000 },
      signupPerIp: { ...t.signupPerIp, limit: 100_000 },
      recoveryPerIp: { ...t.recoveryPerIp, limit: 100_000 },
      recoveryPerAccount: { ...t.recoveryPerAccount, limit: 100_000 },
      mfaPerAccount: { ...t.mfaPerAccount, limit: 100_000 },
    },
    publicUrl: "http://credence.test",
    landingDir: "/nonexistent",
    consoleDir: "/nonexistent",
    ...over,
  };
}

export function base(app: FastifyInstance): string {
  const a = app.server.address() as AddressInfo;
  return `http://127.0.0.1:${a.port}`;
}

export interface Stack {
  credence: CredenceApp;
  portico: PorticoApp;
  echo: ReturnType<typeof buildEcho>;
  credenceUrl: string;
  porticoUrl: string;
  echoUrl: string;
  close(): Promise<void>;
}

export async function startStack(opts: { credence?: Partial<CredenceConfig>; portico?: Partial<PorticoConfig>; routes?: (echoUrl: string, credenceUrl: string) => RouteConfig[] } = {}): Promise<Stack> {
  const credence = await buildCredence(credenceConfig(opts.credence));
  await credence.app.listen({ port: 0, host: "127.0.0.1" });
  const credenceUrl = base(credence.app);

  const echo = buildEcho({ gatewaySecret: GATEWAY_SECRET });
  await echo.listen({ port: 0, host: "127.0.0.1" });
  const echoUrl = base(echo);

  const routes: RouteConfig[] = opts.routes?.(echoUrl, credenceUrl) ?? [
    { id: "echo", prefix: "/api/echo", upstream: echoUrl, stripPrefix: true, auth: "any", scopes: ["echo:read"], minRole: "viewer", timeoutMs: 2000 },
    { id: "echo-slow", prefix: "/api/slow", upstream: echoUrl, stripPrefix: false, auth: "api_key", scopes: [], timeoutMs: 300 },
    { id: "dead", prefix: "/api/dead", upstream: "http://127.0.0.1:9", stripPrefix: true, auth: "none", scopes: [], timeoutMs: 1000 },
    { id: "credence", prefix: "/", upstream: credenceUrl, stripPrefix: false, auth: "none", scopes: [], timeoutMs: 10_000 },
  ];
  const portico = await buildPortico({
    databaseUrl: PORTICO_URL,
    jwksUrl: `${credenceUrl}/.well-known/jwks.json`,
    issuer: "http://credence.test",
    audience: "portico",
    gatewaySecret: GATEWAY_SECRET,
    routes,
    jwtUserRate: { ratePerSec: 50, burst: 100 },
    accessLogFlushMs: 50,
    ...opts.portico,
  });
  await portico.app.listen({ port: 0, host: "127.0.0.1" });
  const porticoUrl = base(portico.app);

  return {
    credence,
    portico,
    echo,
    credenceUrl,
    porticoUrl,
    echoUrl,
    async close() {
      await portico.close();
      await echo.close();
      await credence.close();
    },
  };
}

/** Superuser and owner connections, for setup and for tampering on purpose. */
export const adminPool = () => new pg.Pool({ connectionString: ADMIN_URL, max: 4 });
export const ownerPool = () => new pg.Pool({ connectionString: OWNER_URL, max: 4 });

/**
 * Client pool for tests: up to 64 parallel connections per origin. macOS caps the listen backlog at
 * 128 (kern.ipc.somaxconn), so 200 simultaneous connects get ECONNRESET from the kernel before the
 * server sees them. Requests beyond 64 queue in the client; the server still sees 64 in flight.
 */
const agent = new Agent({ connections: 64, pipelining: 1 });

export interface Json {
  status: number;
  headers: { get(name: string): string | null };
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}

export async function call(baseUrl: string, method: string, path: string, opts: { token?: string; body?: unknown; headers?: Record<string, string> } = {}): Promise<Json> {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.token) headers.authorization = `Bearer ${opts.token}`;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const res = await ufetch(baseUrl + path, { method, headers, body: opts.body === undefined ? undefined : JSON.stringify(opts.body), dispatcher: agent });
  const text = await res.text();
  let body: unknown = text;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    /* non-JSON */
  }
  return { status: res.status, headers: res.headers, body };
}

let n = 0;
export function uniqueEmail(tag = "u"): string {
  return `${tag}-${process.pid}-${Date.now()}-${n++}@example.test`;
}

export const PASSWORD = "correct horse battery staple";

export async function signup(baseUrl: string, tag = "u") {
  const email = uniqueEmail(tag);
  const r = await call(baseUrl, "POST", "/v1/auth/signup", { body: { email, password: PASSWORD, name: tag } });
  if (r.status !== 201) throw new Error(`signup failed: ${r.status} ${JSON.stringify(r.body)}`);
  return { email, userId: r.body.user.id as string, orgId: r.body.orgId as string, access: r.body.accessToken as string, refresh: r.body.refreshToken as string, sessionId: r.body.sessionId as string };
}
