import fs from "node:fs";
import { z } from "zod";
import { ROLES } from "../credence/rbac.js";

export const RouteSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9-]{1,40}$/),
    prefix: z.string().regex(/^\/[A-Za-z0-9/_.-]*$/),
    upstream: z.string().url(),
    stripPrefix: z.boolean().default(false),
    auth: z.enum(["none", "jwt", "api_key", "any"]),
    /** API keys must hold every scope listed. */
    scopes: z.array(z.string()).default([]),
    /** JWT callers must hold at least this org role (checked fresh, not from the token). */
    minRole: z.enum(ROLES).optional(),
    timeoutMs: z.number().int().min(50).max(60_000).default(10_000),
  })
  .strict();
export type RouteConfig = z.infer<typeof RouteSchema>;

export const RoutesFile = z.object({ version: z.literal(1), routes: z.array(RouteSchema).min(1) }).strict();

export interface PorticoConfig {
  databaseUrl: string;
  jwksUrl: string;
  issuer: string;
  audience: string;
  gatewaySecret: string;
  routes: RouteConfig[];
  /** Token bucket for JWT-authenticated callers (per user per org). API keys carry their own. */
  jwtUserRate: { ratePerSec: number; burst: number };
  accessLogFlushMs: number;
  /** How long Portico caches Credence's JWKS. Bounds how long a force-retired kid still verifies here. */
  jwksCacheMaxAgeMs?: number;
}

/** Loads the versioned route table; `${VAR}` in upstream URLs is filled from the environment. */
export function loadRoutes(file: string, env = process.env): RouteConfig[] {
  const raw = fs.readFileSync(file, "utf8").replace(/\$\{([A-Z0-9_]+)\}/g, (_, v: string) => {
    const val = env[v];
    if (!val) throw new Error(`routes file references unset env var ${v}`);
    return val;
  });
  const routes = RoutesFile.parse(JSON.parse(raw)).routes;
  const ids = new Set<string>();
  for (const r of routes) {
    if (ids.has(r.id)) throw new Error(`duplicate route id ${r.id}`);
    ids.add(r.id);
  }
  return routes;
}

const Env = z.object({
  PORTICO_DATABASE_URL: z.string().min(1),
  CREDENCE_JWKS_URL: z.string().url().default("http://127.0.0.1:8401/.well-known/jwks.json"),
  CREDENCE_ISSUER: z.string().url().default("http://127.0.0.1:8401"),
  GATEWAY_SIGNING_SECRET: z.string().min(32),
  PORTICO_ROUTES_FILE: z.string().default("config/portico.routes.json"),
  JWT_USER_RATE_PER_SEC: z.coerce.number().positive().default(20),
  JWT_USER_BURST: z.coerce.number().int().min(1).default(40),
});

export function configFromEnv(env = process.env): PorticoConfig {
  const e = Env.parse(env);
  return {
    databaseUrl: e.PORTICO_DATABASE_URL,
    jwksUrl: e.CREDENCE_JWKS_URL,
    issuer: e.CREDENCE_ISSUER,
    audience: "portico",
    gatewaySecret: e.GATEWAY_SIGNING_SECRET,
    routes: loadRoutes(e.PORTICO_ROUTES_FILE, env),
    jwtUserRate: { ratePerSec: e.JWT_USER_RATE_PER_SEC, burst: e.JWT_USER_BURST },
    accessLogFlushMs: 250,
  };
}

/** Longest-prefix match on path segments ("/api/echo" matches "/api/echo/x", not "/api/echoes"). */
export function matchRoute(routes: RouteConfig[], path: string): RouteConfig | null {
  let best: RouteConfig | null = null;
  for (const r of routes) {
    const p = r.prefix.endsWith("/") && r.prefix !== "/" ? r.prefix.slice(0, -1) : r.prefix;
    const hit = p === "/" || path === p || path.startsWith(p + "/") || path.startsWith(p + "?");
    if (hit && (!best || p.length > best.prefix.length)) best = r;
  }
  return best;
}
