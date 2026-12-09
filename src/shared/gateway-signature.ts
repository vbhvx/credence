/**
 * Gateway → upstream trust (INV-12). Portico signs the identity headers it sets; upstreams (and
 * Credence, for the client IP) accept them only with a valid, fresh signature. Clients cannot
 * forge one without GATEWAY_SIGNING_SECRET, and Portico strips any x-portico-* they send.
 */
import crypto from "node:crypto";
import { constantTimeEqual } from "./crypto.js";

export const SIGNED_HEADERS = [
  "x-request-id",
  "x-portico-ts",
  "x-portico-route",
  "x-portico-auth",
  "x-portico-org",
  "x-portico-subject",
  "x-portico-key-id",
  "x-portico-scopes",
  "x-portico-role",
  "x-portico-client-ip",
] as const;

export const MAX_SKEW_SECONDS = 60;

type HeaderBag = Record<string, string | string[] | undefined>;

function one(h: HeaderBag, name: string): string {
  const v = h[name];
  return Array.isArray(v) ? (v[0] ?? "") : (v ?? "");
}

export function canonical(method: string, path: string, h: HeaderBag): string {
  return ["v1", method.toUpperCase(), path, ...SIGNED_HEADERS.map((n) => one(h, n))].join("\n");
}

export function sign(secret: string, method: string, path: string, h: HeaderBag): string {
  return "v1=" + crypto.createHmac("sha256", secret).update(canonical(method, path, h)).digest("hex");
}

export type VerifyResult = { ok: true } | { ok: false; reason: "missing" | "stale" | "bad_signature" };

export function verify(secret: string, method: string, path: string, h: HeaderBag, nowSec = Date.now() / 1000): VerifyResult {
  const sig = one(h, "x-portico-signature");
  const ts = Number(one(h, "x-portico-ts"));
  if (!sig || !Number.isFinite(ts)) return { ok: false, reason: "missing" };
  if (Math.abs(nowSec - ts) > MAX_SKEW_SECONDS) return { ok: false, reason: "stale" };
  return constantTimeEqual(sig, sign(secret, method, path, h)) ? { ok: true } : { ok: false, reason: "bad_signature" };
}
