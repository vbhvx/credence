import type { FastifyRequest } from "fastify";
import type pg from "pg";
import { withContext } from "../shared/db.js";
import { unauthenticated, notFound, forbidden } from "../shared/errors.js";
import { verify as verifyGatewaySignature } from "../shared/gateway-signature.js";
import type { CredenceConfig } from "./config.js";
import { can, isRole, type Permission, type Role } from "./rbac.js";
import type { Mailer } from "./mailer.js";
import type { SigningKeys } from "./signing-keys.js";
import { verifyAccessToken, type AccessClaims } from "./tokens.js";

export interface Ctx {
  pool: pg.Pool;
  cfg: CredenceConfig;
  keys: SigningKeys;
  mail: Mailer;
}

export interface Principal {
  userId: string;
  sessionId: string;
  claims: AccessClaims;
}

/** Client IP: the socket address, unless a request carries a valid Portico signature (INV-12). */
export function clientIp(ctx: Ctx, req: FastifyRequest): string {
  if (ctx.cfg.gatewaySecret) {
    const v = verifyGatewaySignature(ctx.cfg.gatewaySecret, req.method, req.url, req.headers);
    const ip = req.headers["x-portico-client-ip"];
    if (v.ok && typeof ip === "string" && ip) return ip;
  }
  return req.socket.remoteAddress ?? "unknown";
}

export function bearer(req: FastifyRequest): string | null {
  const h = req.headers.authorization;
  if (typeof h !== "string") return null;
  const m = /^Bearer ([A-Za-z0-9._~+/=-]+)$/.exec(h);
  return m ? m[1]! : null;
}

/**
 * Access token → principal. Signature and claims via jose with the ES256 allow-list, then the
 * session must be live *now* (INV-4): one indexed lookup per request instead of a TTL-long window.
 */
export async function authenticate(ctx: Ctx, req: FastifyRequest): Promise<Principal> {
  const token = bearer(req);
  if (!token) throw unauthenticated();
  const claims = await verifyAccessToken(token, (kid) => ctx.keys.publicKey(kid), {
    issuer: ctx.cfg.issuer,
    audience: ctx.cfg.selfAudience,
  });
  if (!claims) throw unauthenticated();
  const { rows } = await ctx.pool.query(`SELECT user_id, live FROM credence.session_status($1)`, [claims.sid]);
  const s = rows[0];
  if (!s || !s.live || s.user_id !== claims.sub) throw unauthenticated();
  return { userId: claims.sub, sessionId: claims.sid, claims };
}

/** Current role of the principal in an org, read fresh. Non-members get 404 (anti-enumeration). */
export async function orgRole(ctx: Ctx, userId: string, orgId: string): Promise<Role> {
  const role = await withContext(ctx.pool, { userId, orgId }, async (tx) => {
    const { rows } = await tx.query(`SELECT role FROM credence.memberships WHERE org_id = $1 AND user_id = $2`, [orgId, userId]);
    return rows[0]?.role as string | undefined;
  });
  if (!isRole(role)) throw notFound("Organization");
  return role;
}

export async function requireOrgPermission(ctx: Ctx, userId: string, orgId: string, perm: Permission): Promise<Role> {
  const role = await orgRole(ctx, userId, orgId);
  if (!can(role, perm)) throw forbidden();
  return role;
}
