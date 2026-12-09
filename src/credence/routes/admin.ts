import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { withContext } from "../../shared/db.js";
import { forbidden } from "../../shared/errors.js";
import { appendAudit } from "../audit.js";
import { authenticate, clientIp, type Ctx } from "../context.js";

/** Platform-operator routes: signing-key rotation (FR-8). Requires users.is_platform_admin. */
export function adminRoutes(app: FastifyInstance, ctx: Ctx): void {
  async function requireAdmin(req: Parameters<typeof authenticate>[1]) {
    const p = await authenticate(ctx, req);
    const { rows } = await withContext(ctx.pool, { userId: p.userId }, (tx) =>
      tx.query(`SELECT is_platform_admin FROM credence.users WHERE id = $1`, [p.userId]),
    );
    if (!rows[0]?.is_platform_admin) throw forbidden();
    return p;
  }

  app.get("/.well-known/jwks.json", async (_req, reply) => {
    reply.header("cache-control", "public, max-age=60");
    return ctx.keys.jwks();
  });

  app.get("/v1/admin/signing-keys", async (req) => {
    await requireAdmin(req);
    return { keys: await ctx.keys.list(), accessTtlSeconds: ctx.cfg.accessTtlSeconds };
  });

  app.post("/v1/admin/signing-keys/rotate", async (req) => {
    const p = await requireAdmin(req);
    const r = await ctx.keys.rotate();
    await appendAudit(ctx.pool, { userId: p.userId, actorUserId: p.userId, action: "signing_key.rotated", target: `kid:${r.kid}`, metadata: { previous: r.previous }, ip: clientIp(ctx, req), requestId: String(req.id) });
    return r;
  });

  app.post<{ Params: { kid: string } }>("/v1/admin/signing-keys/:kid/retire", async (req) => {
    const p = await requireAdmin(req);
    const kid = z.string().min(10).max(100).parse(req.params.kid);
    const { force } = z.object({ force: z.boolean().default(false) }).strict().parse(req.body ?? {});
    await ctx.keys.retire(kid, force);
    await appendAudit(ctx.pool, { userId: p.userId, actorUserId: p.userId, action: "signing_key.retired", target: `kid:${kid}`, metadata: { force }, ip: clientIp(ctx, req), requestId: String(req.id) });
    return { kid, status: "retired" };
  });
}
