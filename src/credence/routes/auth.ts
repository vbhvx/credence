import crypto from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { withContext } from "../../shared/db.js";
import { AppError, unauthenticated, notFound } from "../../shared/errors.js";
import { appendAudit } from "../audit.js";
import { authenticate, clientIp, type Ctx } from "../context.js";
import { dummyHash, hashPassword, verifyPassword } from "../passwords.js";
import { createSession, refresh, resolveOrg, revokeSession, type TokenPair } from "../sessions.js";
import { throttle } from "../throttle.js";
import { issueAccessToken } from "../tokens.js";
import { sha256 } from "../../shared/crypto.js";
import { issueVerification } from "./account.js";
import { signMfaChallenge } from "../mfa.js";

const Email = z.string().trim().toLowerCase().max(254).email();
// Length rule only, no composition rules (App_Structure_Standard §5.3, NIST 800-63B).
const Password = z.string().min(12).max(128);

const Signup = z.object({ email: Email, password: Password, name: z.string().trim().min(1).max(100), useCookie: z.boolean().optional() }).strict();
const Login = z.object({ email: Email, password: z.string().min(1).max(128), orgId: z.string().uuid().optional(), useCookie: z.boolean().optional() }).strict();
const Refresh = z.object({ refreshToken: z.string().max(512).optional(), useCookie: z.boolean().optional() }).strict();
const SwitchOrg = z.object({ orgId: z.string().uuid() }).strict();

export const COOKIE = "credence_rt";

function cookieFromRequest(req: FastifyRequest): string | null {
  const raw = req.headers.cookie;
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === COOKIE) return decodeURIComponent(v.join("="));
  }
  return null;
}

export function setRefreshCookie(ctx: Ctx, reply: FastifyReply, token: string | null): void {
  const attrs = ["Path=/v1/auth", "HttpOnly", "SameSite=Strict", token ? `Max-Age=${ctx.cfg.refreshTtlSeconds}` : "Max-Age=0"];
  if (ctx.cfg.cookieSecure) attrs.push("Secure");
  reply.header("set-cookie", `${COOKIE}=${token ? encodeURIComponent(token) : ""}; ${attrs.join("; ")}`);
}

/** Browser mode keeps the refresh token out of JS entirely (HttpOnly cookie, not in the body). */
export function sendPair(ctx: Ctx, reply: FastifyReply, pair: TokenPair, useCookie: boolean | undefined, status = 200, extra: object = {}) {
  if (useCookie) setRefreshCookie(ctx, reply, pair.refreshToken);
  const { refreshToken, ...rest } = pair;
  return reply.status(status).send({ ...extra, ...rest, tokenType: "Bearer", ...(useCookie ? {} : { refreshToken }) });
}

function slugFor(email: string): string {
  const base = email.split("@")[0]!.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "org";
  return `${base}-${crypto.randomBytes(3).toString("hex")}`;
}

export function authRoutes(app: FastifyInstance, ctx: Ctx): void {
  app.post("/v1/auth/signup", async (req, reply) => {
    const ip = clientIp(ctx, req);
    await throttle(ctx.pool, ctx.cfg.throttle.signupPerIp, ip);
    const body = Signup.parse(req.body);
    const passwordHash = await hashPassword(body.password);
    const userId = crypto.randomUUID();
    const orgId = crypto.randomUUID();
    try {
      await withContext(ctx.pool, { userId, orgId }, async (tx) => {
        await tx.query(`INSERT INTO credence.users (id, email, name, password_hash) VALUES ($1, $2, $3, $4)`, [userId, body.email, body.name, passwordHash]);
        await tx.query(`INSERT INTO credence.orgs (id, name, slug) VALUES ($1, $2, $3)`, [orgId, `${body.name.slice(0, 80)}'s org`, slugFor(body.email)]);
        await tx.query(`INSERT INTO credence.memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')`, [orgId, userId]);
        await appendAudit(tx, { userId, actorUserId: userId, action: "user.signed_up", ip, requestId: String(req.id) });
        await appendAudit(tx, { orgId, actorUserId: userId, action: "org.created", target: `org:${orgId}`, ip, requestId: String(req.id) });
      });
    } catch (err) {
      // Without email delivery this response reveals that the address exists. Accepted and
      // documented in docs/SECURITY_REVIEW.md; signup is throttled per IP to limit harvesting.
      if ((err as { code?: string }).code === "23505") throw new AppError(409, "CONFLICT", "Could not create an account with these details");
      throw err;
    }
    // Verification never blocks sign-up: the mail goes out and the user carries on.
    await issueVerification(ctx, userId, body.email, String(req.id), ip).catch((err) => req.log.error({ err }, "verification mail failed"));
    const pair = await createSession(ctx, userId, { ip, userAgent: req.headers["user-agent"] ?? null, requestId: String(req.id), orgId });
    return sendPair(ctx, reply, pair, body.useCookie, 201, { user: { id: userId, email: body.email, name: body.name } });
  });

  app.post("/v1/auth/login", async (req, reply) => {
    const ip = clientIp(ctx, req);
    await throttle(ctx.pool, ctx.cfg.throttle.loginPerIp, ip);
    const body = Login.parse(req.body);
    await throttle(ctx.pool, ctx.cfg.throttle.loginPerAccount, body.email);
    const { rows } = await ctx.pool.query(`SELECT id, password_hash, disabled FROM credence.user_for_login($1)`, [body.email]);
    const user = rows[0];
    // Same Argon2id work whether or not the account exists (no timing oracle, INV-6).
    const ok = await verifyPassword(user?.password_hash ?? (await dummyHash()), body.password);
    if (!user || !ok || user.disabled) {
      await appendAudit(ctx.pool, {
        userId: user?.id ?? null,
        action: "auth.login_failed",
        ip,
        requestId: String(req.id),
        // Unknown accounts go to the system chain under a hash, never the raw email.
        metadata: user ? { reason: user.disabled ? "disabled" : "bad_password" } : { reason: "unknown_account", emailSha256: sha256(body.email).toString("hex").slice(0, 16) },
      });
      throw unauthenticated();
    }
    const mfa = await withContext(ctx.pool, { userId: user.id }, (tx) => tx.query(`SELECT totp_enabled_at FROM credence.users WHERE id = $1`, [user.id]));
    if (mfa.rows[0]?.totp_enabled_at) {
      // Password was right; no session yet. The caller must present a second factor.
      const mfaToken = signMfaChallenge(ctx.cfg.kek, { u: user.id, o: body.orgId ?? null, c: body.useCookie === true });
      return reply.send({ mfaRequired: true, mfaToken });
    }
    const pair = await createSession(ctx, user.id, { ip, userAgent: req.headers["user-agent"] ?? null, requestId: String(req.id), orgId: body.orgId ?? null });
    return sendPair(ctx, reply, pair, body.useCookie);
  });

  app.post("/v1/auth/refresh", async (req, reply) => {
    const body = Refresh.parse(req.body ?? {});
    let token = body.refreshToken ?? null;
    let useCookie = body.useCookie;
    if (!token) {
      // Cookie mode requires a custom header: a cross-site form cannot send one (CSRF), and
      // Credence enables no CORS, so a cross-origin script cannot either.
      if (req.headers["x-csrf"] !== "1") throw unauthenticated();
      token = cookieFromRequest(req);
      useCookie = true;
    }
    if (!token) throw unauthenticated();
    try {
      const pair = await refresh(ctx, token, { ip: clientIp(ctx, req), requestId: String(req.id) });
      return sendPair(ctx, reply, pair, useCookie);
    } catch (err) {
      if (useCookie) setRefreshCookie(ctx, reply, null);
      throw err;
    }
  });

  app.post("/v1/auth/logout", async (req, reply) => {
    const p = await authenticate(ctx, req);
    await revokeSession(ctx.pool, p.userId, p.sessionId, "logout", { ip: clientIp(ctx, req), requestId: String(req.id), actorUserId: p.userId });
    setRefreshCookie(ctx, reply, null);
    return reply.status(204).send();
  });

  app.post("/v1/auth/logout-all", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const { rows } = await withContext(ctx.pool, { userId: p.userId }, (tx) =>
      tx.query(`SELECT id FROM credence.sessions WHERE user_id = $1 AND revoked_at IS NULL`, [p.userId]),
    );
    for (const r of rows) {
      await revokeSession(ctx.pool, p.userId, r.id, "logout_all", { ip: clientIp(ctx, req), requestId: String(req.id), actorUserId: p.userId });
    }
    setRefreshCookie(ctx, reply, null);
    return reply.send({ revoked: rows.length });
  });

  app.post("/v1/auth/switch-org", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const { orgId } = SwitchOrg.parse(req.body);
    const org = await withContext(ctx.pool, { userId: p.userId }, async (tx) => {
      const o = await resolveOrg(tx, p.userId, orgId);
      if (o.orgId !== orgId) throw notFound("Organization");
      await tx.query(`UPDATE credence.sessions SET active_org_id = $2 WHERE id = $1`, [p.sessionId, orgId]);
      return o;
    });
    const at = await issueAccessToken(ctx.keys, ctx.cfg, { sub: p.userId, sid: p.sessionId, org: org.orgId, role: org.role });
    return reply.send({ accessToken: at.token, expiresIn: at.expiresIn, tokenType: "Bearer", orgId: org.orgId, role: org.role, sessionId: p.sessionId });
  });

  app.get("/v1/me", async (req) => {
    const p = await authenticate(ctx, req);
    return withContext(ctx.pool, { userId: p.userId }, async (tx) => {
      const u = await tx.query(`SELECT id, email, name, is_platform_admin, created_at, email_verified_at, totp_enabled_at FROM credence.users WHERE id = $1`, [p.userId]);
      const m = await tx.query(
        `SELECT o.id, o.name, o.slug, o.plan, m.role FROM credence.memberships m JOIN credence.orgs o ON o.id = m.org_id
         WHERE m.user_id = $1 ORDER BY m.created_at`,
        [p.userId],
      );
      const user = u.rows[0];
      return {
        user: { id: user.id, email: user.email, name: user.name, isPlatformAdmin: user.is_platform_admin, createdAt: user.created_at, emailVerified: !!user.email_verified_at, mfaEnabled: !!user.totp_enabled_at },
        orgs: m.rows,
        session: { id: p.sessionId, orgId: p.claims.org ?? null, role: p.claims.role ?? null, expiresAt: new Date(p.claims.exp! * 1000).toISOString() },
      };
    });
  });

  app.get("/v1/sessions", async (req) => {
    const p = await authenticate(ctx, req);
    const { rows } = await withContext(ctx.pool, { userId: p.userId }, (tx) =>
      tx.query(
        `SELECT id, created_at, last_used_at, expires_at, revoked_at, revoke_reason, ip, user_agent
         FROM credence.sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100`,
        [p.userId],
      ),
    );
    return { sessions: rows.map((r) => ({ ...r, current: r.id === p.sessionId, active: !r.revoked_at && r.expires_at > new Date() })) };
  });

  app.delete<{ Params: { id: string } }>("/v1/sessions/:id", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const id = z.string().uuid().parse(req.params.id);
    // RLS scopes the UPDATE to the caller's own sessions; someone else's id is simply not found.
    const ok = await revokeSession(ctx.pool, p.userId, id, "user_revoked", { ip: clientIp(ctx, req), requestId: String(req.id), actorUserId: p.userId });
    if (!ok) throw notFound("Session");
    return reply.status(204).send();
  });

  app.get("/v1/me/audit", async (req) => {
    const p = await authenticate(ctx, req);
    const { rows } = await withContext(ctx.pool, { userId: p.userId }, (tx) =>
      tx.query(
        `SELECT seq, action, target, ip, request_id, metadata, created_at, encode(hash, 'hex') AS hash
         FROM credence.audit_log WHERE org_id IS NULL AND user_id = $1 ORDER BY seq DESC LIMIT 100`,
        [p.userId],
      ),
    );
    return { chain: `user:${p.userId}`, entries: rows };
  });
}
