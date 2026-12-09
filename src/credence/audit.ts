/**
 * Hash-chained audit log (FR-7, INV-9). Appends happen only inside Postgres, via the SECURITY
 * DEFINER function credence.audit_append (the runtime role has no INSERT grant). Verification is
 * done here, independently, by recomputing every hash in TypeScript from the stored fields.
 */
import type pg from "pg";
import { sha256 } from "../shared/crypto.js";

export interface AuditEntry {
  orgId?: string | null;
  userId?: string | null; // personal chain when orgId is null
  actorUserId?: string | null;
  actorKeyId?: string | null;
  action: string;
  target?: string | null;
  ip?: string | null;
  requestId?: string | null;
  metadata?: Record<string, unknown>;
}

export async function appendAudit(q: pg.Pool | pg.PoolClient, e: AuditEntry): Promise<{ chain: string; seq: number }> {
  const { rows } = await q.query(
    `SELECT chain, seq FROM credence.audit_append($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [e.orgId ?? null, e.userId ?? null, e.actorUserId ?? null, e.actorKeyId ?? null, e.action, e.target ?? null,
      e.ip ?? null, e.requestId ?? null, JSON.stringify(e.metadata ?? {})],
  );
  return { chain: rows[0].chain, seq: Number(rows[0].seq) };
}

/** Columns needed to recompute a hash. created_ms and metadata_text are taken exactly as stored. */
export const AUDIT_VERIFY_COLUMNS = `chain, seq, (extract(epoch FROM created_at) * 1000)::bigint::text AS created_ms,
  org_id::text, user_id::text, actor_user_id::text, actor_key_id::text, action, target, ip, request_id,
  metadata::text AS metadata_text, prev_hash, hash`;

export interface AuditVerifyRow {
  chain: string;
  seq: string | number;
  created_ms: string;
  org_id: string | null;
  user_id: string | null;
  actor_user_id: string | null;
  actor_key_id: string | null;
  action: string;
  target: string | null;
  ip: string | null;
  request_id: string | null;
  metadata_text: string;
  prev_hash: Buffer;
  hash: Buffer;
}

function field(v: string | null): string {
  return v === null ? "~;" : `${Buffer.byteLength(v, "utf8")}:${v};`;
}

export const GENESIS = Buffer.alloc(32);

export function computeHash(r: AuditVerifyRow, prev: Buffer): Buffer {
  const payload =
    field(r.chain) + field(String(r.seq)) + field(r.created_ms) + field(r.org_id) + field(r.user_id) +
    field(r.actor_user_id) + field(r.actor_key_id) + field(r.action) + field(r.target) + field(r.ip) +
    field(r.request_id) + field(r.metadata_text);
  return sha256(Buffer.concat([Buffer.from(payload, "utf8"), prev]));
}

export type VerifyReport =
  | { ok: true; chain: string; length: number; head: string }
  | { ok: false; chain: string; brokenAtSeq: number; reason: "seq_gap" | "prev_mismatch" | "hash_mismatch" | "head_mismatch"; checked: number };

/**
 * Walks a chain from seq 1. Detects edits (hash_mismatch), deletions and reorders (seq_gap or
 * prev_mismatch) and tail truncation against a head recorded elsewhere (head_mismatch).
 */
export function verifyChain(chain: string, rows: AuditVerifyRow[], head?: { seq: number; hash: Buffer } | null): VerifyReport {
  let prev: Buffer = GENESIS;
  let expected = 1;
  for (const r of rows) {
    const seq = Number(r.seq);
    if (seq !== expected) return { ok: false, chain, brokenAtSeq: expected, reason: "seq_gap", checked: expected - 1 };
    if (!r.prev_hash.equals(prev)) return { ok: false, chain, brokenAtSeq: seq, reason: "prev_mismatch", checked: seq - 1 };
    const h = computeHash(r, prev);
    if (!h.equals(r.hash)) return { ok: false, chain, brokenAtSeq: seq, reason: "hash_mismatch", checked: seq - 1 };
    prev = h;
    expected++;
  }
  const length = expected - 1;
  if (head && (head.seq !== length || !head.hash.equals(prev))) {
    return { ok: false, chain, brokenAtSeq: Math.min(head.seq, length + 1), reason: "head_mismatch", checked: length };
  }
  return { ok: true, chain, length, head: prev.toString("hex") };
}
