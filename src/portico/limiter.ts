/**
 * Rate limits and quotas as atomic Postgres operations (INV-10, INV-11). Correct with any number of
 * gateway replicas, because the database row is the only state.
 */
import type pg from "pg";

/**
 * Token bucket in one statement. ON CONFLICT DO UPDATE takes the row lock; under READ COMMITTED a
 * waiting updater re-evaluates the WHERE against the committed row, so N concurrent callers can
 * never spend more than the tokens present. clock_timestamp() is read per evaluation; later reads
 * only *reduce* credit (updated_at moves forward), so rounding errs on the side of denying.
 */
const BUCKET_SQL = `
INSERT INTO portico.rate_buckets AS b (bucket, tokens, updated_at)
VALUES ($1, $2::float8 - 1, clock_timestamp())
ON CONFLICT (bucket) DO UPDATE
  SET tokens = LEAST($2::float8, b.tokens + EXTRACT(EPOCH FROM clock_timestamp() - b.updated_at)::float8 * $3::float8) - 1,
      updated_at = clock_timestamp()
  WHERE LEAST($2::float8, b.tokens + EXTRACT(EPOCH FROM clock_timestamp() - b.updated_at)::float8 * $3::float8) >= 1
RETURNING tokens`;

export interface BucketResult {
  allowed: boolean;
  remaining: number;
}

export async function takeToken(pool: pg.Pool, bucket: string, burst: number, ratePerSec: number): Promise<BucketResult> {
  const { rows } = await pool.query<{ tokens: number }>(BUCKET_SQL, [bucket, burst, ratePerSec]);
  if (!rows[0]) return { allowed: false, remaining: 0 };
  return { allowed: true, remaining: Math.floor(rows[0].tokens) };
}

export interface AdmitResult {
  allowed: boolean;
  reason: "key_quota" | "org_quota" | null;
  keyUsed: number | null;
  orgUsed: number;
}

/** Daily quotas for key and org: both rows locked, both checked, both incremented or neither. */
export async function admit(pool: pg.Pool, orgId: string, keyId: string | null, keyLimit: number | null, orgLimit: number | null): Promise<AdmitResult> {
  const { rows } = await pool.query(`SELECT allowed, reason, key_used, org_used FROM portico.admit($1, $2, $3, $4)`, [orgId, keyId, keyLimit, orgLimit]);
  const r = rows[0];
  return { allowed: r.allowed, reason: r.reason, keyUsed: r.key_used, orgUsed: r.org_used };
}

export function secondsUntilUtcMidnight(now = new Date()): number {
  const next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - now.getTime()) / 1000));
}
