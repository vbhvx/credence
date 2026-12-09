/**
 * Demo upstream. Shows the contract every service behind Portico should follow: refuse any request
 * without a valid, fresh gateway signature, and take identity only from the signed x-portico-*
 * headers. It echoes what it received so tests can prove spoofed headers never arrive.
 */
import Fastify, { LogController, type FastifyInstance } from "fastify";
import { verify } from "../shared/gateway-signature.js";
import { loggerOptions } from "../shared/logger.js";

export interface Seen {
  requestId: string;
  path: string;
  headers: Record<string, string | string[] | undefined>;
}

export function buildEcho(opts: { gatewaySecret: string }): FastifyInstance & { seen: Seen[] } {
  const app = Fastify({ logger: loggerOptions("echo"), logController: new LogController({ disableRequestLogging: true }) }) as unknown as FastifyInstance & { seen: Seen[] };
  app.seen = [];
  app.removeAllContentTypeParsers();
  app.addContentTypeParser("*", { parseAs: "buffer" }, (_r, b, done) => done(null, b));

  app.all("/*", async (req, reply) => {
    const v = verify(opts.gatewaySecret, req.method, req.url, req.headers);
    if (!v.ok) return reply.status(401).send({ error: { code: "GATEWAY_SIGNATURE_REQUIRED", message: `rejected: ${v.reason}` } });
    const h = req.headers;
    app.seen.push({ requestId: String(h["x-request-id"]), path: req.url, headers: { ...h } });
    if (app.seen.length > 1000) app.seen.shift();
    const url = new URL(req.url, "http://echo");
    const ms = Number(url.searchParams.get("sleep") ?? 0);
    if (ms > 0) await new Promise((r) => setTimeout(r, Math.min(ms, 30_000)));
    return {
      ok: true,
      method: req.method,
      path: req.url,
      requestId: h["x-request-id"],
      identity: {
        auth: h["x-portico-auth"],
        org: h["x-portico-org"],
        subject: h["x-portico-subject"],
        keyId: h["x-portico-key-id"],
        scopes: h["x-portico-scopes"],
        role: h["x-portico-role"],
        clientIp: h["x-portico-client-ip"],
        route: h["x-portico-route"],
      },
      receivedAuthorization: h.authorization ? "present" : "absent",
      bodyBytes: Buffer.isBuffer(req.body) ? req.body.length : 0,
    };
  });
  return app;
}
