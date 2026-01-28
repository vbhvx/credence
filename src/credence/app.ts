import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import Fastify, { LogController, type FastifyInstance } from "fastify";
import fastifyStatic from "@fastify/static";
import type pg from "pg";
import { createPool } from "../shared/db.js";
import { installErrorHandler } from "../shared/errors.js";
import { loggerOptions } from "../shared/logger.js";
import { acceptOrCreateRequestId } from "../shared/request-id.js";
import type { CredenceConfig } from "./config.js";
import type { Ctx } from "./context.js";
import { adminRoutes } from "./routes/admin.js";
import { accountRoutes } from "./routes/account.js";
import { authRoutes } from "./routes/auth.js";
import { orgRoutes } from "./routes/orgs.js";
import { devMailer, type Mailer } from "./mailer.js";
import { SigningKeys } from "./signing-keys.js";

export interface CredenceApp {
  app: FastifyInstance;
  ctx: Ctx;
  close(): Promise<void>;
}

/**
 * CSP. Scripts load from 'self' only; the landing page's few inline scripts (the kit's first-paint
 * class toggles) are allowed by their exact SHA-256 hashes, computed from the file at startup.
 */
function inlineScriptHashes(htmlFile: string): string[] {
  if (!fs.existsSync(htmlFile)) return [];
  const html = fs.readFileSync(htmlFile, "utf8");
  return [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => `'sha256-${crypto.createHash("sha256").update(m[1]!).digest("base64")}'`);
}

const cspFor = (extraScripts: string[]) => [
  "default-src 'self'",
  ["script-src 'self'", ...extraScripts].join(" "),
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join("; ");

export async function buildCredence(cfg: CredenceConfig, opts: { pool?: pg.Pool; mail?: Mailer } = {}): Promise<CredenceApp> {
  const pool = opts.pool ?? createPool(cfg.databaseUrl, 20);
  const keys = new SigningKeys(pool, cfg.kek, cfg.accessTtlSeconds);
  await keys.ensureActive();
  const ctx: Ctx = { pool, cfg, keys, mail: opts.mail ?? devMailer() };

  const app = Fastify({
    logger: loggerOptions("credence"),
    bodyLimit: 64 * 1024,
    trustProxy: false, // client IP comes from a *signed* gateway header only (context.clientIp)
    // INV-13: reuse a well-formed inbound id (e.g. from Portico), otherwise mint one.
    genReqId: (req) => acceptOrCreateRequestId(req.headers["x-request-id"]),
    logController: new LogController({ requestIdLogLabel: "requestId" }),
  });
  installErrorHandler(app);
  const CSP = cspFor(inlineScriptHashes(path.join(cfg.landingDir, "index.html")));

  app.addHook("onSend", async (req, reply, payload) => {
    reply.header("x-request-id", String(req.id));
    reply.header("x-content-type-options", "nosniff");
    reply.header("referrer-policy", "no-referrer");
    reply.header("x-frame-options", "DENY");
    reply.header("content-security-policy", CSP);
    if (req.url.startsWith("/v1/")) reply.header("cache-control", "no-store");
    return payload;
  });

  app.get("/healthz", async () => {
    await pool.query("SELECT 1");
    return { ok: true, service: "credence" };
  });

  authRoutes(app, ctx);
  accountRoutes(app, ctx);
  orgRoutes(app, ctx);
  adminRoutes(app, ctx);

  // Landing page at /, console SPA at /console (both static; built by `npm run build`).
  if (fs.existsSync(cfg.landingDir)) {
    await app.register(fastifyStatic, { root: cfg.landingDir, prefix: "/", index: ["index.html"], wildcard: false });
  }
  const consoleIndex = path.join(cfg.consoleDir, "index.html");
  if (fs.existsSync(consoleIndex)) {
    await app.register(fastifyStatic, { root: cfg.consoleDir, prefix: "/console/", decorateReply: false, wildcard: false });
    const html = fs.readFileSync(consoleIndex);
    const spa = async (_req: unknown, reply: import("fastify").FastifyReply) => reply.type("text/html").send(html);
    app.get("/console", spa);
    app.get("/console/*", spa);
  }

  // Unknown addresses: API paths keep the JSON 404; any other page request goes to the console,
  // which sends a signed-in user to the dashboard and a signed-out one to the sign-in page.
  app.addHook("onRequest", async (req, reply) => {
    if (req.is404 && req.method === "GET" && !req.url.startsWith("/v1/") && !req.url.startsWith("/.well-known/") && !req.url.startsWith("/console") && (req.headers.accept ?? "").includes("text/html")) {
      return reply.redirect("/console/", 302);
    }
  });

  return {
    app,
    ctx,
    async close() {
      await app.close();
      if (!opts.pool) await pool.end();
    },
  };
}
