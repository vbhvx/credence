/**
 * INV-9: the audit log is append-only and hash-chained. The runtime role cannot write it; the owner
 * is stopped by a trigger; and if someone disables the trigger and edits, deletes or truncates,
 * the independent verifier names the first broken seq.
 */
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AUDIT_VERIFY_COLUMNS, verifyChain, type AuditVerifyRow } from "../src/credence/audit.js";
import { APP_URL } from "./helpers/env.js";
import { adminPool, call, ownerPool, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
let app: pg.Pool;
let owner: pg.Pool;
let su: pg.Pool;

beforeAll(async () => {
  s = await startStack();
  app = new pg.Pool({ connectionString: APP_URL, max: 2 });
  owner = ownerPool();
  su = adminPool();
});
afterAll(async () => {
  await app.end();
  await owner.end();
  await su.end();
  await s.close();
});

/** An org with N audit entries (org.created + N-1 key events). */
async function orgWithEntries(n: number) {
  const u = await signup(s.credenceUrl, "aud");
  for (let i = 1; i < n; i++) await call(s.credenceUrl, "POST", `/v1/orgs/${u.orgId}/keys`, { token: u.access, body: { name: `k${i}` } });
  return u;
}

const verify = (u: { orgId: string; access: string }) => call(s.credenceUrl, "GET", `/v1/orgs/${u.orgId}/audit/verify`, { token: u.access });

async function tamper(sql: string, params: unknown[]) {
  // A compromised *owner* must first disable the trigger. (Superuser connection used for brevity.)
  await su.query(`ALTER TABLE credence.audit_log DISABLE TRIGGER audit_log_no_update`);
  try {
    await su.query(sql, params);
  } finally {
    await su.query(`ALTER TABLE credence.audit_log ENABLE TRIGGER audit_log_no_update`);
  }
}

describe("append-only", () => {
  it("credence_app has no INSERT, UPDATE or DELETE on audit_log", async () => {
    await expect(app.query(`INSERT INTO credence.audit_log (chain, seq, action, created_at, prev_hash, hash) VALUES ('x', 1, 'a.b', now(), sha256(''), sha256(''))`)).rejects.toThrow(/permission denied/);
    await expect(app.query(`UPDATE credence.audit_log SET action = 'x.y'`)).rejects.toThrow(/permission denied/);
    await expect(app.query(`DELETE FROM credence.audit_log`)).rejects.toThrow(/permission denied/);
    await expect(app.query(`UPDATE credence.audit_heads SET seq = 0`)).rejects.toThrow(/permission denied/);
  });

  it("even the table owner is blocked by the trigger (UPDATE, DELETE, TRUNCATE)", async () => {
    await orgWithEntries(1);
    await expect(owner.query(`UPDATE credence.audit_log SET action = 'x.y' WHERE id = (SELECT max(id) FROM credence.audit_log)`)).rejects.toThrow(/append-only/);
    await expect(owner.query(`DELETE FROM credence.audit_log WHERE id = (SELECT max(id) FROM credence.audit_log)`)).rejects.toThrow(/append-only/);
    await expect(owner.query(`TRUNCATE credence.audit_log`)).rejects.toThrow(/append-only/);
  });
});

describe("hash chain", () => {
  it("an untouched chain verifies, and the API returns the head", async () => {
    const u = await orgWithEntries(4);
    const v = await verify(u);
    expect(v.body).toMatchObject({ ok: true, length: 4 });
    const head = await call(s.credenceUrl, "GET", `/v1/orgs/${u.orgId}/audit/head`, { token: u.access });
    expect(head.body.seq).toBe(4);
    expect(head.body.hash).toBe(v.body.head);
  });

  it("editing a field (metadata) is detected at that seq", async () => {
    const u = await orgWithEntries(5);
    await tamper(`UPDATE credence.audit_log SET metadata = '{"name":"innocent"}' WHERE chain = $1 AND seq = 3`, [`org:${u.orgId}`]);
    expect((await verify(u)).body).toMatchObject({ ok: false, brokenAtSeq: 3, reason: "hash_mismatch" });
  });

  it("editing the actor or the timestamp is detected", async () => {
    const u = await orgWithEntries(3);
    await tamper(`UPDATE credence.audit_log SET actor_user_id = gen_random_uuid() WHERE chain = $1 AND seq = 2`, [`org:${u.orgId}`]);
    expect((await verify(u)).body).toMatchObject({ ok: false, brokenAtSeq: 2 });
    const w = await orgWithEntries(3);
    await tamper(`UPDATE credence.audit_log SET created_at = created_at - interval '1 day' WHERE chain = $1 AND seq = 1`, [`org:${w.orgId}`]);
    expect((await verify(w)).body).toMatchObject({ ok: false, brokenAtSeq: 1 });
  });

  it("recomputing the edited row's hash still breaks the next link", async () => {
    const u = await orgWithEntries(4);
    const chain = `org:${u.orgId}`;
    // Attacker edits row 2 and fixes its own hash properly...
    await tamper(`UPDATE credence.audit_log SET target = 'key:forged' WHERE chain = $1 AND seq = 2`, [chain]);
    const rows = (await su.query<AuditVerifyRow>(`SELECT ${AUDIT_VERIFY_COLUMNS} FROM credence.audit_log WHERE chain = $1 ORDER BY seq`, [chain])).rows;
    const { computeHash } = await import("../src/credence/audit.js");
    const fixed = computeHash(rows[1]!, rows[1]!.prev_hash);
    await tamper(`UPDATE credence.audit_log SET hash = $2 WHERE chain = $1 AND seq = 2`, [chain, fixed]);
    // ...but row 3 still points at the old hash.
    expect((await verify(u)).body).toMatchObject({ ok: false, brokenAtSeq: 3, reason: "prev_mismatch" });
  });

  it("deleting a middle row is detected as a gap", async () => {
    const u = await orgWithEntries(5);
    await tamper(`DELETE FROM credence.audit_log WHERE chain = $1 AND seq = 2`, [`org:${u.orgId}`]);
    expect((await verify(u)).body).toMatchObject({ ok: false, brokenAtSeq: 2, reason: "seq_gap" });
  });

  it("truncating the tail is detected against the recorded head", async () => {
    const u = await orgWithEntries(4);
    const head = (await call(s.credenceUrl, "GET", `/v1/orgs/${u.orgId}/audit/head`, { token: u.access })).body;
    await tamper(`DELETE FROM credence.audit_log WHERE chain = $1 AND seq = 4`, [`org:${u.orgId}`]);
    expect((await verify(u)).body).toMatchObject({ ok: false, reason: "head_mismatch" });
    // Even if the attacker also rewinds audit_heads, the externally recorded head disagrees.
    await su.query(`UPDATE credence.audit_heads SET seq = 3, hash = (SELECT hash FROM credence.audit_log WHERE chain = $1 AND seq = 3) WHERE chain = $1`, [`org:${u.orgId}`]);
    const rows = (await su.query<AuditVerifyRow>(`SELECT ${AUDIT_VERIFY_COLUMNS} FROM credence.audit_log WHERE chain = $1 ORDER BY seq`, [`org:${u.orgId}`])).rows;
    expect(verifyChain(`org:${u.orgId}`, rows, { seq: head.seq, hash: Buffer.from(head.hash, "hex") })).toMatchObject({ ok: false, reason: "head_mismatch" });
  });

  it("50 concurrent appends to one chain produce a gap-free, valid chain", async () => {
    const u = await orgWithEntries(1);
    const res = await Promise.all(Array.from({ length: 50 }, (_, i) => call(s.credenceUrl, "POST", `/v1/orgs/${u.orgId}/keys`, { token: u.access, body: { name: `p${i}` } })));
    expect(res.every((r) => r.status === 201)).toBe(true);
    expect((await verify(u)).body).toMatchObject({ ok: true, length: 51 });
  });

  it("the verifier is independent: it recomputes hashes in TypeScript from raw columns", async () => {
    const u = await orgWithEntries(2);
    const rows = (await su.query<AuditVerifyRow>(`SELECT ${AUDIT_VERIFY_COLUMNS} FROM credence.audit_log WHERE chain = $1 ORDER BY seq`, [`org:${u.orgId}`])).rows;
    expect(verifyChain(`org:${u.orgId}`, rows).ok).toBe(true);
    const flipped = rows.map((r, i) => (i === 1 ? { ...r, action: "key.revoked" } : r));
    expect(verifyChain(`org:${u.orgId}`, flipped)).toMatchObject({ ok: false, brokenAtSeq: 2 });
  });
});
