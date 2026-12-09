/**
 * ES256 signing keys with rotation (FR-8, INV-14). Private JWKs are stored AES-256-GCM encrypted
 * under CREDENCE_KEK; the DB check constraint also refuses a public_jwk that contains "d".
 *   rotate(): new key → active, previous active → retiring (still published in JWKS)
 *   retire(): retiring → retired (unpublished) once it has been retiring ≥ access TTL + skew
 */
import { calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, type CryptoKey, type JWK } from "jose";
import type pg from "pg";
import { open, seal } from "../shared/crypto.js";
import { AppError } from "../shared/errors.js";

export const RETIRE_SKEW_SECONDS = 60;

interface Row {
  kid: string;
  public_jwk: JWK;
  private_jwk_enc: Buffer;
  status: "active" | "retiring" | "retired";
  created_at: Date;
  retiring_at: Date | null;
  retired_at: Date | null;
}

export interface KeySummary {
  kid: string;
  status: Row["status"];
  createdAt: string;
  retiringAt: string | null;
  retiredAt: string | null;
  retireAllowedAt: string | null;
}

export class SigningKeys {
  private cache: { at: number; active: { kid: string; key: CryptoKey }; publics: Map<string, CryptoKey>; jwks: JWK[] } | null = null;

  constructor(
    private readonly pool: pg.Pool,
    private readonly kek: Buffer,
    private readonly accessTtlSeconds: number,
    private readonly cacheMs = 30_000,
  ) {}

  invalidate(): void {
    this.cache = null;
  }

  private async newKeyRow(client: pg.PoolClient | pg.Pool, status: "active") {
    const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
    const pub = await exportJWK(publicKey);
    const priv = await exportJWK(privateKey);
    const kid = await calculateJwkThumbprint(pub);
    const publicJwk = { ...pub, kid, alg: "ES256", use: "sig" };
    await client.query(
      `INSERT INTO credence.signing_keys (kid, alg, public_jwk, private_jwk_enc, status) VALUES ($1, 'ES256', $2, $3, $4)`,
      [kid, publicJwk, seal(this.kek, Buffer.from(JSON.stringify(priv))), status],
    );
    return kid;
  }

  /** Creates the first key if none is active. Safe to race: the partial unique index arbitrates. */
  async ensureActive(): Promise<void> {
    const { rows } = await this.pool.query<Row>(`SELECT * FROM credence.signing_keys WHERE status = 'active'`);
    if (rows[0]) {
      try {
        open(this.kek, rows[0].private_jwk_enc);
      } catch {
        throw new Error("CREDENCE_KEK cannot decrypt the active signing key (wrong KEK?). Refusing to start.");
      }
      return;
    }
    try {
      await this.newKeyRow(this.pool, "active");
    } catch (err) {
      if ((err as { code?: string }).code !== "23505") throw err;
    }
    this.invalidate();
  }

  async rotate(): Promise<{ kid: string; previous: string | null }> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const prev = await client.query(
        `UPDATE credence.signing_keys SET status = 'retiring', retiring_at = now() WHERE status = 'active' RETURNING kid`,
      );
      const kid = await this.newKeyRow(client, "active");
      await client.query("COMMIT");
      this.invalidate();
      return { kid, previous: prev.rows[0]?.kid ?? null };
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async retire(kid: string, force = false): Promise<void> {
    const { rows } = await this.pool.query<Row>(`SELECT * FROM credence.signing_keys WHERE kid = $1`, [kid]);
    const row = rows[0];
    if (!row) throw new AppError(404, "NOT_FOUND", "Signing key not found");
    if (row.status !== "retiring") throw new AppError(409, "CONFLICT", `Key is ${row.status}; only a retiring key can be retired`);
    const allowedAt = row.retiring_at!.getTime() + (this.accessTtlSeconds + RETIRE_SKEW_SECONDS) * 1000;
    if (!force && Date.now() < allowedAt) {
      throw new AppError(409, "CONFLICT", "Tokens signed by this key may still be live; wait for the access TTL or force");
    }
    await this.pool.query(`UPDATE credence.signing_keys SET status = 'retired', retired_at = now() WHERE kid = $1 AND status = 'retiring'`, [kid]);
    this.invalidate();
  }

  async list(): Promise<KeySummary[]> {
    const { rows } = await this.pool.query<Row>(`SELECT * FROM credence.signing_keys ORDER BY created_at DESC`);
    return rows.map((r) => ({
      kid: r.kid,
      status: r.status,
      createdAt: r.created_at.toISOString(),
      retiringAt: r.retiring_at?.toISOString() ?? null,
      retiredAt: r.retired_at?.toISOString() ?? null,
      retireAllowedAt: r.retiring_at
        ? new Date(r.retiring_at.getTime() + (this.accessTtlSeconds + RETIRE_SKEW_SECONDS) * 1000).toISOString()
        : null,
    }));
  }

  private async load() {
    if (this.cache && Date.now() - this.cache.at < this.cacheMs) return this.cache;
    const { rows } = await this.pool.query<Row>(
      `SELECT * FROM credence.signing_keys WHERE status IN ('active', 'retiring') ORDER BY created_at DESC`,
    );
    const activeRow = rows.find((r) => r.status === "active");
    if (!activeRow) throw new Error("no active signing key; call ensureActive()");
    const priv = JSON.parse(open(this.kek, activeRow.private_jwk_enc).toString("utf8")) as JWK;
    const publics = new Map<string, CryptoKey>();
    for (const r of rows) publics.set(r.kid, (await importJWK(r.public_jwk, "ES256")) as CryptoKey);
    this.cache = {
      at: Date.now(),
      active: { kid: activeRow.kid, key: (await importJWK(priv, "ES256")) as CryptoKey },
      publics,
      jwks: rows.map((r) => r.public_jwk),
    };
    return this.cache;
  }

  async active(): Promise<{ kid: string; key: CryptoKey }> {
    return (await this.load()).active;
  }

  /** Public key for a kid, or null if unknown/retired. Reloads once on a miss (another replica rotated). */
  async publicKey(kid: string): Promise<CryptoKey | null> {
    let c = await this.load();
    if (!c.publics.has(kid)) {
      this.invalidate();
      c = await this.load();
    }
    return c.publics.get(kid) ?? null;
  }

  async jwks(): Promise<{ keys: JWK[] }> {
    return { keys: (await this.load()).jwks };
  }
}
