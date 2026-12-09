import crypto from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { randomAlnum, randomToken, sha256 } from "../../shared/crypto.js";
import { withContext } from "../../shared/db.js";
import { AppError, conflict, forbidden, notFound } from "../../shared/errors.js";
import { appendAudit, AUDIT_VERIFY_COLUMNS, verifyChain, type AuditVerifyRow } from "../audit.js";
import { authenticate, clientIp, orgRole, requireOrgPermission, type Ctx } from "../context.js";
import { canGrant, canModifyMember, isRole, permissionsOf, ROLES } from "../rbac.js";
import { planLimits } from "../../shared/plans.js";

const OrgId = z.string().uuid();
const RoleS = z.enum(ROLES);
const Scope = z.string().regex(/^[a-z][a-z0-9_.-]*:[a-z]+$/, "scope must look like resource:action").max(64);

const CreateOrg = z.object({ name: z.string().trim().min(1).max(100), slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/).optional() }).strict();
const AddMember = z.object({ email: z.string().trim().toLowerCase().email().max(254), role: RoleS }).strict();
const ChangeRole = z.object({ role: RoleS }).strict();
const CreateKey = z
  .object({
    name: z.string().trim().min(1).max(100),
    scopes: z.array(Scope).max(20).default([]),
    expiresInDays: z.number().int().min(1).max(365).optional(),
    ratePerSec: z.number().positive().max(10_000).optional(),
    burst: z.number().int().min(1).max(100_000).optional(),
    dailyQuota: z.number().int().min(0).max(100_000_000).nullable().optional(),
  })
  .strict();


export function orgRoutes(app: FastifyInstance, ctx: Ctx): void {
  const meta = (req: { id: unknown }, ip: string) => ({ ip, requestId: String(req.id) });

  app.get("/v1/orgs", async (req) => {
    const p = await authenticate(ctx, req);
    const { rows } = await withContext(ctx.pool, { userId: p.userId }, (tx) =>
      tx.query(
        `SELECT o.id, o.name, o.slug, o.plan, o.created_at, m.role FROM credence.memberships m
         JOIN credence.orgs o ON o.id = m.org_id WHERE m.user_id = $1 ORDER BY m.created_at`,
        [p.userId],
      ),
    );
    return { orgs: rows };
  });

  app.post("/v1/orgs", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const body = CreateOrg.parse(req.body);
    const orgId = crypto.randomUUID();
    const slug = body.slug ?? `${body.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "org"}-${crypto.randomBytes(3).toString("hex")}`;
    try {
      await withContext(ctx.pool, { userId: p.userId, orgId }, async (tx) => {
        await tx.query(`INSERT INTO credence.orgs (id, name, slug) VALUES ($1, $2, $3)`, [orgId, body.name, slug]);
        await tx.query(`INSERT INTO credence.memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')`, [orgId, p.userId]);
        await appendAudit(tx, { orgId, actorUserId: p.userId, action: "org.created", target: `org:${orgId}`, ...meta(req, clientIp(ctx, req)) });
      });
    } catch (err) {
      if ((err as { code?: string }).code === "23505") throw conflict("Slug already taken");
      throw err;
    }
    return reply.status(201).send({ id: orgId, name: body.name, slug, plan: "free", role: "owner" });
  });

  app.get<{ Params: { org: string } }>("/v1/orgs/:org", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    const role = await orgRole(ctx, p.userId, orgId);
    const { rows } = await withContext(ctx.pool, { userId: p.userId, orgId }, (tx) =>
      tx.query(`SELECT id, name, slug, plan, api_daily_quota, created_at FROM credence.orgs WHERE id = $1`, [orgId]),
    );
    const o = rows[0];
    return { ...o, role, permissions: permissionsOf(role), limits: planLimits(o.plan, o.api_daily_quota) };
  });

  // ---- members ---------------------------------------------------------------------------
  app.get<{ Params: { org: string } }>("/v1/orgs/:org/members", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    await requireOrgPermission(ctx, p.userId, orgId, "members:read");
    const { rows } = await withContext(ctx.pool, { userId: p.userId, orgId }, (tx) =>
      tx.query(
        `SELECT u.id AS user_id, u.email, u.name, m.role, m.created_at FROM credence.memberships m
         JOIN credence.users u ON u.id = m.user_id WHERE m.org_id = $1 ORDER BY m.created_at`,
        [orgId],
      ),
    );
    return { members: rows };
  });

  app.post<{ Params: { org: string } }>("/v1/orgs/:org/members", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    const body = AddMember.parse(req.body);
    const myRole = await orgRole(ctx, p.userId, orgId);
    if (!canGrant(myRole, body.role)) throw forbidden();
    const { rows } = await ctx.pool.query(`SELECT credence.user_id_by_email($1) AS id`, [body.email]);
    const userId = rows[0]?.id;
    if (!userId) throw notFound("User");
    try {
      await withContext(ctx.pool, { userId: p.userId, orgId }, async (tx) => {
        await tx.query(`INSERT INTO credence.memberships (org_id, user_id, role) VALUES ($1, $2, $3)`, [orgId, userId, body.role]);
        await appendAudit(tx, { orgId, actorUserId: p.userId, action: "member.added", target: `user:${userId}`, metadata: { role: body.role }, ...meta(req, clientIp(ctx, req)) });
      });
    } catch (err) {
      if ((err as { code?: string }).code === "23505") throw conflict("Already a member");
      throw err;
    }
    return reply.status(201).send({ userId, role: body.role });
  });

  /** Role change or removal, with the last-owner guard (INV-7) under row locks on the owner rows. */
  async function changeMember(req: { id: unknown }, ip: string, actor: string, orgId: string, target: string, next: z.infer<typeof RoleS> | null) {
    await orgRole(ctx, actor, orgId); // non-members: 404 before anything else
    const self = actor === target;
    await withContext(ctx.pool, { userId: actor, orgId }, async (tx) => {
      // Lock every owner row first so two concurrent demotions cannot both see "2 owners".
      const owners = await tx.query(`SELECT user_id FROM credence.memberships WHERE org_id = $1 AND role = 'owner' FOR UPDATE`, [orgId]);
      // Re-read the actor's own role under lock: a role read before the lock could be stale (TOCTOU).
      const mine = await tx.query(`SELECT role FROM credence.memberships WHERE org_id = $1 AND user_id = $2 FOR SHARE`, [orgId, actor]);
      const myRole = mine.rows[0]?.role;
      if (!isRole(myRole)) throw notFound("Organization");
      const cur = await tx.query(`SELECT role FROM credence.memberships WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, [orgId, target]);
      const current = cur.rows[0]?.role;
      if (!current) throw notFound("Member");
      const leaving = self && next === null;
      if (!leaving && !canModifyMember(myRole, current, next)) throw forbidden();
      if (current === "owner" && next !== "owner" && owners.rowCount === 1) {
        throw new AppError(409, "LAST_OWNER", "An organization must keep at least one owner");
      }
      if (next === null) {
        await tx.query(`DELETE FROM credence.memberships WHERE org_id = $1 AND user_id = $2`, [orgId, target]);
      } else {
        await tx.query(`UPDATE credence.memberships SET role = $3 WHERE org_id = $1 AND user_id = $2`, [orgId, target, next]);
      }
      await appendAudit(tx, {
        orgId,
        actorUserId: actor,
        action: next === null ? "member.removed" : "member.role_changed",
        target: `user:${target}`,
        metadata: next === null ? { from: current } : { from: current, to: next },
        ...meta(req, ip),
      });
    });
  }

  app.patch<{ Params: { org: string; user: string } }>("/v1/orgs/:org/members/:user", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    const target = z.string().uuid().parse(req.params.user);
    const { role } = ChangeRole.parse(req.body);
    await changeMember(req, clientIp(ctx, req), p.userId, orgId, target, role);
    return { userId: target, role };
  });

  app.delete<{ Params: { org: string; user: string } }>("/v1/orgs/:org/members/:user", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    const target = z.string().uuid().parse(req.params.user);
    await changeMember(req, clientIp(ctx, req), p.userId, orgId, target, null);
    return reply.status(204).send();
  });

  // ---- API keys ----------------------------------------------------------------------------
  app.get<{ Params: { org: string } }>("/v1/orgs/:org/keys", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    await requireOrgPermission(ctx, p.userId, orgId, "keys:read");
    const { rows } = await withContext(ctx.pool, { userId: p.userId, orgId }, (tx) =>
      tx.query(
        `SELECT id, prefix, name, scopes, created_at, expires_at, revoked_at, last_used_at, rate_per_sec, burst, daily_quota,
                created_by FROM credence.api_keys WHERE org_id = $1 ORDER BY created_at DESC`,
        [orgId],
      ),
    );
    return {
      keys: rows.map((k) => ({
        ...k,
        display: `crd_${k.prefix}_…`,
        status: k.revoked_at ? "revoked" : k.expires_at && k.expires_at <= new Date() ? "expired" : "active",
      })),
    };
  });

  app.post<{ Params: { org: string } }>("/v1/orgs/:org/keys", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    await requireOrgPermission(ctx, p.userId, orgId, "keys:manage");
    const body = CreateKey.parse(req.body);
    const id = crypto.randomUUID();
    const prefix = randomAlnum(12);
    const secret = randomToken();
    const key = `crd_${prefix}_${secret}`;
    const row = await withContext(ctx.pool, { userId: p.userId, orgId }, async (tx) => {
      const { rows } = await tx.query(
        `INSERT INTO credence.api_keys (id, org_id, prefix, secret_hash, name, scopes, created_by, expires_at, rate_per_sec, burst, daily_quota)
         VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8::int IS NULL THEN NULL ELSE now() + make_interval(days => $8::int) END,
                 COALESCE($9::real, 10), COALESCE($10::int, 20), $11::int)
         RETURNING id, prefix, name, scopes, created_at, expires_at, rate_per_sec, burst, daily_quota`,
        [id, orgId, prefix, sha256(secret), body.name, body.scopes, p.userId, body.expiresInDays ?? null, body.ratePerSec ?? null, body.burst ?? null, body.dailyQuota ?? null],
      );
      await appendAudit(tx, { orgId, actorUserId: p.userId, action: "key.created", target: `key:${id}`, metadata: { prefix, scopes: body.scopes, name: body.name }, ...meta(req, clientIp(ctx, req)) });
      return rows[0];
    });
    // The only time the plaintext exists outside the caller: this response. Never logged or stored.
    return reply.status(201).send({ ...row, key, notice: "Store this key now. It cannot be shown again." });
  });

  app.delete<{ Params: { org: string; id: string } }>("/v1/orgs/:org/keys/:id", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    const id = z.string().uuid().parse(req.params.id);
    await requireOrgPermission(ctx, p.userId, orgId, "keys:manage");
    const ok = await withContext(ctx.pool, { userId: p.userId, orgId }, async (tx) => {
      const r = await tx.query(`UPDATE credence.api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING prefix`, [id]);
      if (!r.rowCount) return false;
      await appendAudit(tx, { orgId, actorUserId: p.userId, action: "key.revoked", target: `key:${id}`, metadata: { prefix: r.rows[0].prefix }, ...meta(req, clientIp(ctx, req)) });
      return true;
    });
    if (!ok) throw notFound("Active key");
    return reply.status(204).send();
  });

  // ---- audit -------------------------------------------------------------------------------
  app.get<{ Params: { org: string }; Querystring: { before?: string; limit?: string } }>("/v1/orgs/:org/audit", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    await requireOrgPermission(ctx, p.userId, orgId, "audit:read");
    const limit = z.coerce.number().int().min(1).max(200).default(50).parse(req.query.limit);
    const before = z.coerce.number().int().min(1).optional().parse(req.query.before);
    const { rows } = await withContext(ctx.pool, { userId: p.userId, orgId }, (tx) =>
      tx.query(
        `SELECT seq, action, target, actor_user_id, actor_key_id, ip, request_id, metadata, created_at,
                encode(prev_hash, 'hex') AS prev_hash, encode(hash, 'hex') AS hash
         FROM credence.audit_log WHERE org_id = $1 AND ($2::bigint IS NULL OR seq < $2) ORDER BY seq DESC LIMIT $3`,
        [orgId, before ?? null, limit],
      ),
    );
    return { chain: `org:${orgId}`, entries: rows.map((r) => ({ ...r, seq: Number(r.seq) })) };
  });

  app.get<{ Params: { org: string } }>("/v1/orgs/:org/audit/verify", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    await requireOrgPermission(ctx, p.userId, orgId, "audit:read");
    return withContext(ctx.pool, { userId: p.userId, orgId }, async (tx) => {
      const chain = `org:${orgId}`;
      const rows = (await tx.query<AuditVerifyRow>(`SELECT ${AUDIT_VERIFY_COLUMNS} FROM credence.audit_log WHERE chain = $1 ORDER BY seq`, [chain])).rows;
      const head = (await tx.query(`SELECT seq, hash FROM credence.audit_heads WHERE chain = $1`, [chain])).rows[0];
      return verifyChain(chain, rows, head ? { seq: Number(head.seq), hash: head.hash } : null);
    });
  });

  /** Publish this externally (e.g. daily) to detect tail truncation by someone who owns the DB. */
  app.get<{ Params: { org: string } }>("/v1/orgs/:org/audit/head", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    await requireOrgPermission(ctx, p.userId, orgId, "audit:read");
    const { rows } = await withContext(ctx.pool, { userId: p.userId, orgId }, (tx) =>
      tx.query(`SELECT chain, seq, encode(hash, 'hex') AS hash FROM credence.audit_heads WHERE chain = $1`, [`org:${orgId}`]),
    );
    return rows[0] ? { ...rows[0], seq: Number(rows[0].seq), at: new Date().toISOString() } : { chain: `org:${orgId}`, seq: 0, hash: null };
  });

  // ---- usage (gateway counters, read through RLS) ------------------------------------------
  app.get<{ Params: { org: string } }>("/v1/orgs/:org/usage", async (req) => {
    const p = await authenticate(ctx, req);
    const orgId = OrgId.parse(req.params.org);
    await requireOrgPermission(ctx, p.userId, orgId, "usage:read");
    return withContext(ctx.pool, { userId: p.userId, orgId }, async (tx) => {
      const o = (await tx.query(`SELECT plan, api_daily_quota FROM credence.orgs WHERE id = $1`, [orgId])).rows[0];
      const counters = await tx.query(
        `SELECT subject, period::text AS period, used FROM portico.quota_counters WHERE org_id = $1 AND period >= (now() AT TIME ZONE 'UTC')::date - 6
         ORDER BY period DESC, subject`,
        [orgId],
      );
      const recent = await tx.query(
        `SELECT ts, request_id, route_id, method, path, status, latency_ms, key_id, user_id, auth, decision
         FROM portico.access_log WHERE org_id = $1 ORDER BY ts DESC LIMIT 50`,
        [orgId],
      );
      const byStatus = await tx.query(
        `SELECT decision, count(*)::int AS n FROM portico.access_log WHERE org_id = $1 AND ts > now() - interval '24 hours' GROUP BY decision`,
        [orgId],
      );
      return { plan: o.plan, limits: planLimits(o.plan, o.api_daily_quota), counters: counters.rows, decisions24h: byStatus.rows, recent: recent.rows };
    });
  });
}
