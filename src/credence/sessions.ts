/**
 * Sessions and refresh-token families (FR-2, FR-4, INV-2, INV-3).
 * One login = one session = one refresh family. Each refresh spends the presented token (a
 * conditional UPDATE is the race arbiter) and issues a child. Presenting a spent token is treated
 * as theft: the whole family is revoked, including the newest token the legitimate client holds.
 */
import crypto from "node:crypto";
import type pg from "pg";
import { randomToken, sha256 } from "../shared/crypto.js";
import { withContext, type Tx } from "../shared/db.js";
import { unauthenticated } from "../shared/errors.js";
import { appendAudit } from "./audit.js";
import type { Ctx } from "./context.js";
import { isRole, type Role } from "./rbac.js";
import { issueAccessToken } from "./tokens.js";

export const REFRESH_PREFIX = "crt_";

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  sessionId: string;
  orgId: string | null;
  role: Role | null;
}

async function newRefreshToken(ctx: Ctx, tx: Tx, userId: string, sessionId: string, parentId: string | null): Promise<string> {
  const token = REFRESH_PREFIX + randomToken();
  await tx.query(
    `INSERT INTO credence.refresh_tokens (id, session_id, user_id, token_hash, parent_id, expires_at)
     VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))`,
    [crypto.randomUUID(), sessionId, userId, sha256(token), parentId, ctx.cfg.refreshTtlSeconds],
  );
  return token;
}

/** Org the access token is scoped to: the wanted one if still a member, else the oldest membership. */
export async function resolveOrg(tx: Tx, userId: string, wanted: string | null): Promise<{ orgId: string | null; role: Role | null }> {
  const { rows } = await tx.query(
    `SELECT org_id, role FROM credence.memberships WHERE user_id = $1
     ORDER BY (org_id IS NOT DISTINCT FROM $2::uuid) DESC, created_at ASC LIMIT 1`,
    [userId, wanted],
  );
  const r = rows[0];
  return r && isRole(r.role) ? { orgId: r.org_id, role: r.role } : { orgId: null, role: null };
}

export async function createSession(
  ctx: Ctx,
  userId: string,
  meta: { ip: string; userAgent: string | null; requestId: string; orgId?: string | null },
): Promise<TokenPair> {
  const sessionId = crypto.randomUUID();
  const out = await withContext(ctx.pool, { userId }, async (tx) => {
    const org = await resolveOrg(tx, userId, meta.orgId ?? null);
    await tx.query(
      `INSERT INTO credence.sessions (id, user_id, active_org_id, expires_at, ip, user_agent)
       VALUES ($1, $2, $3, now() + make_interval(secs => $4), $5, $6)`,
      [sessionId, userId, org.orgId, ctx.cfg.sessionTtlSeconds, meta.ip, meta.userAgent?.slice(0, 512) ?? null],
    );
    const refreshToken = await newRefreshToken(ctx, tx, userId, sessionId, null);
    await appendAudit(tx, { userId, actorUserId: userId, action: "session.created", target: `session:${sessionId}`, ip: meta.ip, requestId: meta.requestId });
    return { refreshToken, ...org };
  });
  const at = await issueAccessToken(ctx.keys, ctx.cfg, { sub: userId, sid: sessionId, org: out.orgId, role: out.role });
  return { accessToken: at.token, refreshToken: out.refreshToken, expiresIn: at.expiresIn, sessionId, orgId: out.orgId, role: out.role };
}

export async function revokeSession(
  pool: pg.Pool,
  userId: string,
  sessionId: string,
  reason: string,
  meta: { ip?: string | null; requestId?: string | null; actorUserId?: string | null },
): Promise<boolean> {
  return withContext(pool, { userId }, async (tx) => {
    const { rowCount } = await tx.query(
      `UPDATE credence.sessions SET revoked_at = now(), revoke_reason = $2 WHERE id = $1 AND revoked_at IS NULL`,
      [sessionId, reason],
    );
    await tx.query(`UPDATE credence.refresh_tokens SET used_at = COALESCE(used_at, now()) WHERE session_id = $1`, [sessionId]);
    if (rowCount) {
      await appendAudit(tx, {
        userId,
        actorUserId: meta.actorUserId ?? null,
        action: reason === "refresh_reuse" ? "refresh.reuse_detected" : "session.revoked",
        target: `session:${sessionId}`,
        ip: meta.ip ?? null,
        requestId: meta.requestId ?? null,
        metadata: { reason },
      });
    }
    return (rowCount ?? 0) > 0;
  });
}

class ReuseDetected extends Error {}

export async function refresh(ctx: Ctx, presented: string, meta: { ip: string; requestId: string }): Promise<TokenPair> {
  if (!presented.startsWith(REFRESH_PREFIX) || presented.length > 128) throw unauthenticated();
  const hash = sha256(presented);
  const { rows } = await ctx.pool.query(`SELECT id, session_id, user_id, used_at, expires_at FROM credence.refresh_lookup($1)`, [hash]);
  const tok = rows[0];
  if (!tok) throw unauthenticated();
  if (tok.used_at) {
    await revokeSession(ctx.pool, tok.user_id, tok.session_id, "refresh_reuse", meta);
    throw unauthenticated();
  }
  if (tok.expires_at.getTime() <= Date.now()) throw unauthenticated();

  let out: { refreshToken: string; orgId: string | null; role: Role | null };
  try {
    out = await withContext(ctx.pool, { userId: tok.user_id }, async (tx) => {
      // The arbiter (INV-2): of N concurrent presenters, exactly one sees a row here.
      const spent = await tx.query(
        `UPDATE credence.refresh_tokens SET used_at = now() WHERE id = $1 AND used_at IS NULL RETURNING id`,
        [tok.id],
      );
      if (!spent.rowCount) throw new ReuseDetected();
      const s = await tx.query(
        `UPDATE credence.sessions SET last_used_at = now()
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > now() RETURNING active_org_id`,
        [tok.session_id],
      );
      if (!s.rowCount) throw unauthenticated();
      const org = await resolveOrg(tx, tok.user_id, s.rows[0].active_org_id);
      const refreshToken = await newRefreshToken(ctx, tx, tok.user_id, tok.session_id, tok.id);
      return { refreshToken, ...org };
    });
  } catch (err) {
    if (err instanceof ReuseDetected) {
      await revokeSession(ctx.pool, tok.user_id, tok.session_id, "refresh_reuse", meta);
      throw unauthenticated();
    }
    throw err;
  }
  const at = await issueAccessToken(ctx.keys, ctx.cfg, { sub: tok.user_id, sid: tok.session_id, org: out.orgId, role: out.role });
  return { accessToken: at.token, refreshToken: out.refreshToken, expiresIn: at.expiresIn, sessionId: tok.session_id, orgId: out.orgId, role: out.role };
}
