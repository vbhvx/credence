/**
 * Access log: one structured JSON line per request (stdout, via pino) plus a Postgres row for the
 * console's usage page. Rows are buffered and flushed in batches; a crash loses at most one flush
 * interval of *log rows*. Quotas are unaffected, since counters are written synchronously.
 */
import type pg from "pg";

export interface AccessRow {
  ts: Date;
  requestId: string;
  routeId: string | null;
  method: string;
  path: string;
  status: number;
  latencyMs: number;
  orgId: string | null;
  keyId: string | null;
  userId: string | null;
  auth: string;
  decision: string;
  clientIp: string | null;
}

export class AccessLog {
  private buf: AccessRow[] = [];
  private timer: NodeJS.Timeout;
  private flushing: Promise<void> = Promise.resolve();

  constructor(private readonly pool: pg.Pool, flushMs: number, private readonly maxBuffer = 5000) {
    this.timer = setInterval(() => void this.flush(), flushMs);
    this.timer.unref();
  }

  push(row: AccessRow): void {
    if (this.buf.length >= this.maxBuffer) this.buf.shift(); // bounded memory if the DB is down
    this.buf.push(row);
  }

  flush(): Promise<void> {
    this.flushing = this.flushing.then(() => this.doFlush()).catch(() => undefined);
    return this.flushing;
  }

  private async doFlush(): Promise<void> {
    if (!this.buf.length) return;
    const rows = this.buf.splice(0, this.buf.length);
    const col = <K extends keyof AccessRow>(k: K) => rows.map((r) => r[k]);
    await this.pool.query(
      `INSERT INTO portico.access_log (ts, request_id, route_id, method, path, status, latency_ms, org_id, key_id, user_id, auth, decision, client_ip)
       SELECT * FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::text[], $6::int[], $7::real[],
                            $8::uuid[], $9::uuid[], $10::uuid[], $11::text[], $12::text[], $13::text[])`,
      [col("ts"), col("requestId"), col("routeId"), col("method"), col("path"), col("status"), col("latencyMs"),
        col("orgId"), col("keyId"), col("userId"), col("auth"), col("decision"), col("clientIp")],
    );
    const keys = [...new Set(rows.map((r) => r.keyId).filter((k): k is string => !!k))];
    if (keys.length) await this.pool.query(`SELECT credence.touch_api_keys($1::uuid[])`, [keys]);
  }

  async close(): Promise<void> {
    clearInterval(this.timer);
    await this.flush();
  }
}
