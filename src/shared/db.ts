import pg from "pg";

export type Db = pg.Pool;
export type Tx = pg.PoolClient;

export function createPool(connectionString: string, max = 10): pg.Pool {
  const pool = new pg.Pool({ connectionString, max, idleTimeoutMillis: 10_000 });
  // An idle client erroring (e.g. Postgres restart) must not crash the process.
  pool.on("error", () => undefined);
  return pool;
}

export interface TenantContext {
  userId?: string | null;
  orgId?: string | null;
}

/**
 * Runs fn in a transaction with RLS context set via set_config(..., is_local = true). The setting
 * dies with the transaction, so a pooled connection never carries one request's tenant into the
 * next (Latch's pattern). There is deliberately no way to pass a "bypass" flag (Latch's gap).
 */
export async function withContext<T>(pool: pg.Pool, ctx: TenantContext, fn: (tx: Tx) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "SELECT set_config('app.user_id', $1, true), set_config('app.org_id', $2, true)",
      [ctx.userId ?? "", ctx.orgId ?? ""],
    );
    const out = await fn(client);
    await client.query("COMMIT");
    return out;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}
