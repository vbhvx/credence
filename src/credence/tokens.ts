/**
 * Access tokens (FR-3, INV-5). ES256 only: the accepted algorithm list comes from the server, never
 * from the token header, so `alg: none`, HS256-with-the-public-key and RS256 tokens all fail.
 */
import crypto from "node:crypto";
import { SignJWT, jwtVerify, decodeProtectedHeader, type JWTPayload } from "jose";
import type { SigningKeys } from "./signing-keys.js";
import type { Role } from "./rbac.js";

export const ALGORITHMS = ["ES256"];
export const CLOCK_TOLERANCE_SECONDS = 5;

export interface AccessClaims extends JWTPayload {
  sub: string;
  sid: string;
  org?: string;
  role?: Role;
}

export interface TokenConfig {
  issuer: string;
  audience: string[];
  accessTtlSeconds: number;
}

export async function issueAccessToken(keys: SigningKeys, cfg: TokenConfig, claims: { sub: string; sid: string; org?: string | null; role?: Role | null }) {
  const { kid, key } = await keys.active();
  const body: Record<string, unknown> = { sid: claims.sid };
  if (claims.org) body.org = claims.org;
  if (claims.role) body.role = claims.role;
  const token = await new SignJWT(body)
    .setProtectedHeader({ alg: "ES256", kid, typ: "at+jwt" })
    .setSubject(claims.sub)
    .setIssuer(cfg.issuer)
    .setAudience(cfg.audience)
    .setIssuedAt()
    .setNotBefore("0s")
    .setExpirationTime(`${cfg.accessTtlSeconds}s`)
    .setJti(crypto.randomUUID())
    .sign(key);
  return { token, kid, expiresIn: cfg.accessTtlSeconds };
}

/**
 * Verifies signature, alg, iss, aud, exp/nbf/iat and required claims. Returns null on any failure;
 * callers map that to one generic 401 (no oracle about which check failed).
 */
export async function verifyAccessToken(
  token: string,
  resolveKey: (kid: string) => Promise<CryptoKey | null>,
  opts: { issuer: string; audience: string },
): Promise<AccessClaims | null> {
  try {
    const header = decodeProtectedHeader(token);
    if (header.alg !== "ES256" || typeof header.kid !== "string") return null;
    const key = await resolveKey(header.kid);
    if (!key) return null;
    const { payload } = await jwtVerify(token, key, {
      algorithms: ALGORITHMS,
      issuer: opts.issuer,
      audience: opts.audience,
      requiredClaims: ["sub", "sid", "exp", "iat", "nbf", "jti"],
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
      typ: "at+jwt",
    });
    if (typeof payload.sid !== "string" || typeof payload.sub !== "string") return null;
    return payload as AccessClaims;
  } catch {
    return null;
  }
}
