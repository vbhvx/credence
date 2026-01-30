/**
 * FR-8 / INV-14: signing-key rotation with overlap, retirement and JWKS contents.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { adminPool, call, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
let admin: Awaited<ReturnType<typeof signup>>;

beforeAll(async () => {
  s = await startStack({ portico: { jwksCacheMaxAgeMs: 50 } });
  admin = await signup(s.credenceUrl, "padmin");
  const pool = adminPool();
  await pool.query(`UPDATE credence.users SET is_platform_admin = true WHERE id = $1`, [admin.userId]);
  await pool.end();
});
afterAll(async () => s.close());

const jwks = async () => (await call(s.credenceUrl, "GET", "/.well-known/jwks.json")).body.keys as { kid: string; d?: string; kty: string; alg: string }[];

describe("JWKS and key rotation", () => {
  it("JWKS publishes only public EC keys (no private parts)", async () => {
    const keys = await jwks();
    expect(keys.length).toBeGreaterThan(0);
    for (const k of keys) {
      expect(k.kty).toBe("EC");
      expect(k.alg).toBe("ES256");
      expect(k.d).toBeUndefined();
    }
  });

  it("private keys are stored only encrypted; the DB refuses a public_jwk with a private part", async () => {
    const pool = adminPool();
    const { rows } = await pool.query(`SELECT public_jwk, private_jwk_enc FROM credence.signing_keys`);
    for (const r of rows) {
      expect(r.public_jwk.d).toBeUndefined();
      expect(r.private_jwk_enc.toString("utf8")).not.toContain('"d"');
    }
    await expect(
      pool.query(`INSERT INTO credence.signing_keys (kid, alg, public_jwk, private_jwk_enc, status) VALUES ('x-test', 'ES256', '{"d":"leak"}', '\\x00', 'retired')`),
    ).rejects.toThrow(/signing_keys_public_jwk_check/);
    await pool.end();
  });

  it("only platform admins can rotate", async () => {
    const nobody = await signup(s.credenceUrl, "notadmin");
    expect((await call(s.credenceUrl, "POST", "/v1/admin/signing-keys/rotate", { token: nobody.access })).status).toBe(403);
  });

  it("rotate → old tokens still verify (retiring) → new tokens use the new kid → forced retire kills old tokens", async () => {
    const user = await signup(s.credenceUrl, "rotuser");
    const oldToken = user.access;
    const oldKid = JSON.parse(Buffer.from(oldToken.split(".")[0]!, "base64url").toString()).kid;

    const rot = await call(s.credenceUrl, "POST", "/v1/admin/signing-keys/rotate", { token: admin.access });
    expect(rot.status).toBe(200);
    expect(rot.body.previous).toBe(oldKid);
    const newKid = rot.body.kid;
    expect(newKid).not.toBe(oldKid);

    let keys = await jwks();
    expect(keys.map((k) => k.kid).sort()).toEqual([oldKid, newKid].sort());

    // Overlap: the old token keeps working at both verifiers.
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: oldToken })).status).toBe(200);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: oldToken })).status).toBe(200);

    // New tokens carry the new kid, and Portico fetches the new key on the unknown kid.
    const fresh = await call(s.credenceUrl, "POST", "/v1/auth/refresh", { body: { refreshToken: user.refresh } });
    const freshKid = JSON.parse(Buffer.from(fresh.body.accessToken.split(".")[0]!, "base64url").toString()).kid;
    expect(freshKid).toBe(newKid);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: fresh.body.accessToken })).status).toBe(200);

    // Exactly one active key.
    const list = await call(s.credenceUrl, "GET", "/v1/admin/signing-keys", { token: fresh.body.accessToken });
    expect(list.status).toBe(403); // rotuser is not an admin
    const adminRe = await call(s.credenceUrl, "POST", "/v1/auth/refresh", { body: { refreshToken: admin.refresh } });
    admin.refresh = adminRe.body.refreshToken;
    admin.access = adminRe.body.accessToken;
    const l2 = await call(s.credenceUrl, "GET", "/v1/admin/signing-keys", { token: admin.access });
    expect(l2.body.keys.filter((k: { status: string }) => k.status === "active")).toHaveLength(1);

    // Retire is refused before access TTL + skew has passed, unless forced.
    const early = await call(s.credenceUrl, "POST", `/v1/admin/signing-keys/${oldKid}/retire`, { token: admin.access, body: {} });
    expect(early.status).toBe(409);
    const forced = await call(s.credenceUrl, "POST", `/v1/admin/signing-keys/${oldKid}/retire`, { token: admin.access, body: { force: true } });
    expect(forced.status).toBe(200);

    keys = await jwks();
    expect(keys.map((k) => k.kid)).toEqual([newKid]);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: oldToken })).status).toBe(401);
    await new Promise((r) => setTimeout(r, 2100)); // Portico JWKS cache (50 ms here) + refetch cooldown (2 s)
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: oldToken })).status).toBe(401);
  });

  it("the database allows at most one active key", async () => {
    const pool = adminPool();
    await expect(pool.query(`UPDATE credence.signing_keys SET status = 'active' WHERE status = 'retired'`)).rejects.toThrow(/signing_keys_one_active/);
    await pool.end();
  });
});
