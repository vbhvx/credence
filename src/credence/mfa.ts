/** Stateless login challenge: HMAC-signed {user, org, cookie-mode, expiry}. It grants nothing alone. */
import crypto from "node:crypto";
import { constantTimeEqual } from "../shared/crypto.js";

const TTL_MS = 5 * 60 * 1000;
export interface Challenge { u: string; o: string | null; c: boolean }

const key = (kek: Buffer) => crypto.createHmac("sha256", kek).update("credence-mfa-challenge-v1").digest();
const mac = (kek: Buffer, body: string) => crypto.createHmac("sha256", key(kek)).update(body).digest("base64url");

export function signMfaChallenge(kek: Buffer, c: Challenge, now = Date.now()): string {
  const body = Buffer.from(JSON.stringify({ ...c, e: now + TTL_MS })).toString("base64url");
  return `${body}.${mac(kek, body)}`;
}

export function verifyMfaChallenge(kek: Buffer, token: string, now = Date.now()): Challenge | null {
  const [body, sig] = token.split(".");
  if (!body || !sig || token.length > 600 || !constantTimeEqual(mac(kek, body), sig)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Challenge & { e: number };
    if (typeof p.u !== "string" || typeof p.e !== "number" || p.e < now) return null;
    return { u: p.u, o: p.o ?? null, c: p.c === true };
  } catch {
    return null;
  }
}
