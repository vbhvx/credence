/**
 * Gateway authentication. Two credentials:
 *   API key  `crd_<prefix>_<secret>` in `x-api-key` or `Authorization: Bearer`. Looked up by prefix
 *            through credence.lookup_api_key, compared in constant time, checked for revoke/expiry
 *            on every request (INV-4: no cache, so revocation is immediate).
 *   JWT      ES256 access token from Credence, verified against its JWKS with aud=portico, then
 *            its session checked live via credence.session_status.
 */
import { createRemoteJWKSet, type CryptoKey } from "jose";
import type pg from "pg";
import { constantTimeEqual, sha256 } from "../shared/crypto.js";
import { verifyAccessToken } from "../credence/tokens.js";
import { isRole, RANK, type Role } from "../credence/rbac.js";
import { planLimits } from "../shared/plans.js";
import type { PorticoConfig, RouteConfig } from "./config.js";

export const API_KEY_RE = /^crd_([a-z0-9]{12})_([A-Za-z0-9_-]{43})$/;

export interface Identity {
  kind: "api_key" | "jwt";
  orgId: string;
  subject: string; // key:<id> | user:<id>
  keyId: string | null;
  userId: string | null;
  scopes: string[];
  role: Role | null;
  bucket: { id: string; burst: number; ratePerSec: number };
  keyQuota: number | null;
  orgQuota: number | null;
}

export type AuthOutcome = { ok: true; identity: Identity } | { ok: false; status: 401 | 403 };

type Headers = Record<string, string | string[] | undefined>;

const DUMMY_DIGEST = sha256("portico-dummy-key-digest");

export function extractCredential(h: Headers): { type: "api_key"; prefix: string; secret: string } | { type: "jwt"; token: string } | { type: "malformed" } | null {
  const xKey = typeof h["x-api-key"] === "string" ? h["x-api-key"] : null;
  const auth = typeof h.authorization === "string" ? h.authorization : null;
  const raw = xKey ?? (auth?.startsWith("Bearer ") ? auth.slice(7) : null);
  if (!raw) return auth || xKey ? { type: "malformed" } : null;
  if (raw.startsWith("crd_")) {
    const m = API_KEY_RE.exec(raw);
    return m ? { type: "api_key", prefix: m[1]!, secret: m[2]! } : { type: "malformed" };
  }
  if (xKey) return { type: "malformed" };
  return { type: "jwt", token: raw };
}

export class GatewayAuth {
  private jwks: ReturnType<typeof createRemoteJWKSet>;

  constructor(private readonly pool: pg.Pool, private readonly cfg: PorticoConfig) {
    this.jwks = createRemoteJWKSet(new URL(cfg.jwksUrl), {
      cooldownDuration: 2_000, // refetch at most every 2 s when an unknown kid shows up (rotation)
      cacheMaxAge: cfg.jwksCacheMaxAgeMs ?? 60_000,
      timeoutDuration: 3_000,
    });
  }

  async authenticate(h: Headers, route: RouteConfig): Promise<AuthOutcome> {
    const cred = extractCredential(h);
    if (!cred || cred.type === "malformed") return { ok: false, status: 401 };
    if (cred.type === "api_key") {
      if (route.auth === "jwt") return { ok: false, status: 401 };
      return this.apiKey(cred.prefix, cred.secret, route);
    }
    if (route.auth === "api_key") return { ok: false, status: 401 };
    return this.jwt(cred.token, route);
  }

  private async apiKey(prefix: string, secret: string, route: RouteConfig): Promise<AuthOutcome> {
    const { rows } = await this.pool.query(
      `SELECT id, org_id, secret_hash, scopes, expires_at, revoked_at, rate_per_sec, burst, daily_quota, org_plan, org_daily_quota
       FROM credence.lookup_api_key($1)`,
      [prefix],
    );
    const k = rows[0];
    // Always do the digest compare, even for an unknown prefix, so timing does not reveal prefixes.
    const match = constantTimeEqual(sha256(secret), k?.secret_hash ?? DUMMY_DIGEST);
    if (!k || !match) return { ok: false, status: 401 };
    if (k.revoked_at || (k.expires_at && k.expires_at.getTime() <= Date.now())) return { ok: false, status: 401 };
    const scopes: string[] = k.scopes ?? [];
    if (!route.scopes.every((s) => scopes.includes(s))) return { ok: false, status: 403 };
    return {
      ok: true,
      identity: {
        kind: "api_key",
        orgId: k.org_id,
        subject: `key:${k.id}`,
        keyId: k.id,
        userId: null,
        scopes,
        role: null,
        bucket: { id: `key:${k.id}`, burst: k.burst, ratePerSec: k.rate_per_sec },
        keyQuota: k.daily_quota,
        orgQuota: planLimits(k.org_plan, k.org_daily_quota).apiRequestsPerDay,
      },
    };
  }

  private async jwt(token: string, route: RouteConfig): Promise<AuthOutcome> {
    const claims = await verifyAccessToken(
      token,
      async (kid) => {
        try {
          return (await this.jwks({ alg: "ES256", kid })) as CryptoKey;
        } catch {
          return null;
        }
      },
      { issuer: this.cfg.issuer, audience: this.cfg.audience },
    );
    if (!claims) return { ok: false, status: 401 };
    const s = (await this.pool.query(`SELECT user_id, live FROM credence.session_status($1)`, [claims.sid])).rows[0];
    if (!s || !s.live || s.user_id !== claims.sub) return { ok: false, status: 401 };
    if (!claims.org) return { ok: false, status: 403 };
    // The role is read fresh: a demotion takes effect now, not when the token expires.
    const m = (await this.pool.query(`SELECT role, org_plan, org_daily_quota FROM credence.member_role($1, $2)`, [claims.sub, claims.org])).rows[0];
    if (!m || !isRole(m.role)) return { ok: false, status: 403 };
    if (route.minRole && RANK[m.role as Role] < RANK[route.minRole]) return { ok: false, status: 403 };
    return {
      ok: true,
      identity: {
        kind: "jwt",
        orgId: claims.org,
        subject: `user:${claims.sub}`,
        keyId: null,
        userId: claims.sub,
        scopes: [],
        role: m.role,
        bucket: { id: `user:${claims.sub}:${claims.org}`, ...this.cfg.jwtUserRate },
        keyQuota: null,
        orgQuota: planLimits(m.org_plan, m.org_daily_quota).apiRequestsPerDay,
      },
    };
  }
}
