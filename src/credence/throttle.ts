/**
 * Login/signup throttling: fixed window in Postgres, one atomic upsert per check, shared by every
 * replica (pattern from 7_Fellow src/server/security/rate-limit.ts). Identifiers are hashed.
 */
import type pg from "pg";
import { sha256 } from "../shared/crypto.js";
import { AppError } from "../shared/errors.js";
import type { ThrottleRule } from "./config.js";

export async function throttle(pool: pg.Pool, rule: ThrottleRule, identifier: string): Promise<void> {
  const windowMs = rule.windowSeconds * 1000;
  const windowStart = new Date(Math.floor(Date.now() / windowMs) * windowMs);
  const { rows } = await pool.query<{ count: number }>(
    `INSERT INTO credence.auth_throttle (key_hash, window_start, count) VALUES ($1, $2, 1)
     ON CONFLICT (key_hash, window_start) DO UPDATE SET count = credence.auth_throttle.count + 1
     RETURNING count`,
    [sha256(`${rule.name}:${identifier}`), windowStart],
  );
  if (rows[0]!.count > rule.limit) {
    const retry = Math.max(1, Math.ceil((windowStart.getTime() + windowMs - Date.now()) / 1000));
    throw new AppError(429, "RATE_LIMITED", "Too many attempts. Try again later.", { "retry-after": String(retry) });
  }
}
