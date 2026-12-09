/**
 * Portico: the edge. Pipeline per request (BLUEPRINT §7 "gateway admission order"):
 *   request id → strip internal headers → route → authenticate → authorize → rate bucket → quotas
 *   → sign identity headers → proxy → access log
 * Any unexpected failure (e.g. Postgres down) fails closed with 503: nothing is admitted unchecked.
 */
import Fastify, { LogController, type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import type pg from "pg";
import { createPool } from "../shared/db.js";
import { AppError, installErrorHandler, unauthenticated } from "../shared/errors.js";
import { sign } from "../shared/gateway-signature.js";
import { loggerOptions } from "../shared/logger.js";
import { acceptOrCreateRequestId } from "../shared/request-id.js";
import { AccessLog } from "./access-log.js";
import { GatewayAuth, type Identity } from "./auth.js";
import { matchRoute, type PorticoConfig, type RouteConfig } from "./config.js";
import { admit, secondsUntilUtcMidnight, takeToken } from "./limiter.js";

export interface PorticoApp {
  app: FastifyInstance;
  /** The config this instance was built with (tests start a second replica from it). */
  cfgForTests(): PorticoConfig;
  pool: pg.Pool;
  accessLog: AccessLog;
  auth: GatewayAuth;
  close(): Promise<void>;
}

const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"]);

/** INV-12: anything a client could use to impersonate the gateway or spoof its origin. */
export function isInternalHeader(name: string): boolean {
  const n = name.toLowerCase();
  return n.startsWith("x-portico-") || n.startsWith("x-credence-") || n.startsWith("x-forwarded-") || n === "forwarded" || n === "x-real-ip" || n === "x-request-id";
}

interface Meta {
  route: RouteConfig | null;
  identity: Identity | null;
  decision: string;
}

declare module "fastify" {
  interface FastifyRequest {
    portico?: Meta;
  }
}

export async function buildPortico(cfg: PorticoConfig, opts: { pool?: pg.Pool } = {}): Promise<PorticoApp> {
  const pool = opts.pool ?? createPool(cfg.databaseUrl, 40);
  const accessLog = new AccessLog(pool, cfg.accessLogFlushMs);
  const auth = new GatewayAuth(pool, cfg);

  const app = Fastify({
    logger: loggerOptions("portico"),
    bodyLimit: 1024 * 1024,
    trustProxy: false,
    genReqId: (req) => acceptOrCreateRequestId(req.headers["x-request-id"]),
    logController: new LogController({ requestIdLogLabel: "requestId", disableRequestLogging: true }),
  });
  installErrorHandler(app);
  // Proxy bodies untouched: no JSON parsing at the edge.
  app.removeAllContentTypeParsers();
  app.addContentTypeParser("*", { parseAs: "buffer" }, (_req, body, done) => done(null, body));

  app.addHook("onRequest", async (req, reply) => {
    req.portico = { route: null, identity: null, decision: "pending" };
    reply.header("x-request-id", String(req.id));
  });

  app.addHook("onResponse", async (req, reply) => {
    const m = req.portico;
    const id = m?.identity;
    const row = {
      ts: new Date(),
      requestId: String(req.id),
      routeId: m?.route?.id ?? null,
      method: req.method,
      path: req.url.split("?")[0]!.slice(0, 512),
      status: reply.statusCode,
      latencyMs: Math.round(reply.elapsedTime * 100) / 100,
      orgId: id?.orgId ?? null,
      keyId: id?.keyId ?? null,
      userId: id?.userId ?? null,
      auth: id?.kind ?? "none",
      decision: m?.decision ?? "unknown",
      clientIp: req.socket.remoteAddress ?? null,
    };
    req.log.info({ access: row }, "access");
    if (row.routeId) accessLog.push(row);
  });

  app.get("/_portico/health", async () => {
    await pool.query("SELECT 1");
    return { ok: true, service: "portico", routes: cfg.routes.length };
  });

  // Read-only route table for the console (any signed-in user with an org).
  app.get("/_portico/routes", async (req) => {
    const out = await auth.authenticate(req.headers, { id: "_routes", prefix: "/_portico", upstream: "http://x", stripPrefix: false, auth: "jwt", scopes: [], timeoutMs: 1 });
    if (!out.ok) throw out.status === 401 ? unauthenticated() : new AppError(403, "FORBIDDEN", "Forbidden");
    return { routes: cfg.routes.map(({ upstream, ...r }) => ({ ...r, upstream: new URL(upstream).origin })) };
  });

  async function proxy(req: FastifyRequest, reply: FastifyReply) {
    const meta = req.portico!;
    const url = new URL(req.url, "http://gateway.invalid");
    if (url.pathname.startsWith("/_portico")) throw new AppError(404, "NOT_FOUND", "Route not found");
    const route = matchRoute(cfg.routes, url.pathname);
    meta.route = route;
    if (!route) {
      meta.decision = "no_route";
      throw new AppError(404, "NOT_FOUND", "No route for this path");
    }

    let identity: Identity | null = null;
    try {
      if (route.auth !== "none") {
        const out = await auth.authenticate(req.headers, route);
        if (!out.ok) {
          meta.decision = out.status === 401 ? "unauthenticated" : "forbidden";
          throw out.status === 401 ? unauthenticated() : new AppError(403, "FORBIDDEN", "Credential lacks the scope or role this route requires");
        }
        identity = out.identity;
        meta.identity = identity;

        const bucket = await takeToken(pool, identity.bucket.id, identity.bucket.burst, identity.bucket.ratePerSec);
        reply.header("ratelimit-limit", String(identity.bucket.burst));
        reply.header("ratelimit-remaining", String(bucket.remaining));
        if (!bucket.allowed) {
          meta.decision = "rate_limited";
          throw new AppError(429, "RATE_LIMITED", "Rate limit exceeded", { "retry-after": String(Math.max(1, Math.ceil(1 / identity.bucket.ratePerSec))) });
        }
        const q = await admit(pool, identity.orgId, identity.keyId, identity.keyQuota, identity.orgQuota);
        if (identity.orgQuota !== null) reply.header("x-quota-remaining", String(Math.max(0, identity.orgQuota - q.orgUsed)));
        if (!q.allowed) {
          meta.decision = q.reason ?? "quota";
          throw new AppError(429, "QUOTA_EXCEEDED", "Daily quota exhausted", { "retry-after": String(secondsUntilUtcMidnight()) });
        }
      }
    } catch (err) {
      if (err instanceof AppError) throw err;
      // Fail closed: if we cannot check, we do not admit.
      meta.decision = "gateway_error";
      req.log.error({ err }, "admission check failed");
      throw new AppError(503, "GATEWAY_UNAVAILABLE", "Gateway temporarily unavailable");
    }

    // Build upstream request: drop hop-by-hop and every internal header the client sent (INV-12).
    const upstreamPath = route.stripPrefix ? url.pathname.slice(route.prefix.replace(/\/$/, "").length) || "/" : url.pathname;
    const target = new URL(upstreamPath + url.search, route.upstream);
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined || HOP_BY_HOP.has(k) || isInternalHeader(k)) continue;
      // An authenticated route consumes the credential; it is never forwarded upstream.
      if (route.auth !== "none" && (k === "authorization" || k === "x-api-key")) continue;
      headers[k] = Array.isArray(v) ? v.join(", ") : v;
    }
    const signed: Record<string, string> = {
      "x-request-id": String(req.id),
      "x-portico-ts": String(Math.floor(Date.now() / 1000)),
      "x-portico-route": route.id,
      "x-portico-auth": identity?.kind ?? "none",
      "x-portico-org": identity?.orgId ?? "",
      "x-portico-subject": identity?.subject ?? "",
      "x-portico-key-id": identity?.keyId ?? "",
      "x-portico-scopes": identity?.scopes.join(" ") ?? "",
      "x-portico-role": identity?.role ?? "",
      "x-portico-client-ip": req.socket.remoteAddress ?? "",
    };
    Object.assign(headers, signed);
    headers["x-portico-signature"] = sign(cfg.gatewaySecret, req.method, target.pathname + target.search, signed);

    const hasBody = req.method !== "GET" && req.method !== "HEAD" && Buffer.isBuffer(req.body) && req.body.length > 0;
    let res: Response;
    try {
      res = await fetch(target, {
        method: req.method,
        headers,
        body: hasBody ? new Uint8Array(req.body as Buffer) : undefined,
        redirect: "manual",
        signal: AbortSignal.timeout(route.timeoutMs),
      });
    } catch (err) {
      const timeout = (err as Error).name === "TimeoutError";
      meta.decision = timeout ? "upstream_timeout" : "upstream_error";
      throw timeout ? new AppError(504, "UPSTREAM_TIMEOUT", "Upstream timed out") : new AppError(502, "UPSTREAM_UNAVAILABLE", "Upstream unavailable");
    }
    meta.decision = "proxied";
    const body = Buffer.from(await res.arrayBuffer());
    reply.status(res.status);
    res.headers.forEach((v, k) => {
      // fetch already decoded the body, so its encoding/length headers no longer apply.
      if (HOP_BY_HOP.has(k) || k === "content-encoding" || k === "x-request-id" || k === "set-cookie") return;
      reply.header(k, v);
    });
    const cookies = res.headers.getSetCookie();
    if (cookies.length) reply.header("set-cookie", cookies);
    return reply.send(body);
  }

  app.all("/", proxy);
  app.all("/*", proxy);

  return {
    app,
    cfgForTests: () => cfg,
    pool,
    accessLog,
    auth,
    async close() {
      await app.close();
      await accessLog.close();
      if (!opts.pool) await pool.end();
    },
  };
}
