/**
 * INV-4: revoked or expired sessions and keys fail on the very next request, at Credence and at
 * Portico. Nothing is cached between the revoke and the check.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { adminPool, call, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
beforeAll(async () => {
  s = await startStack();
});
afterAll(async () => s.close());

async function newKey(u: { orgId: string; access: string }, body: Record<string, unknown> = {}) {
  const r = await call(s.credenceUrl, "POST", `/v1/orgs/${u.orgId}/keys`, { token: u.access, body: { name: "k", scopes: ["echo:read"], ...body } });
  expect(r.status).toBe(201);
  return r.body as { id: string; key: string; prefix: string };
}

describe("immediate revocation", () => {
  it("API key: works, is revoked, and the next gateway request is 401", async () => {
    const u = await signup(s.credenceUrl, "krev");
    const k = await newKey(u);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": k.key } })).status).toBe(200);
    expect((await call(s.credenceUrl, "DELETE", `/v1/orgs/${u.orgId}/keys/${k.id}`, { token: u.access })).status).toBe(204);
    const after = await call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": k.key } });
    expect(after.status).toBe(401);
    expect(after.body.error.code).toBe("UNAUTHENTICATED");
  });

  it("API key: revoke while 50 requests are in flight; every request after the revoke commits is refused", async () => {
    const u = await signup(s.credenceUrl, "krace");
    const k = await newKey(u, { burst: 10_000, ratePerSec: 10_000 });
    const before = Array.from({ length: 50 }, () => call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": k.key } }));
    await call(s.credenceUrl, "DELETE", `/v1/orgs/${u.orgId}/keys/${k.id}`, { token: u.access });
    await Promise.all(before);
    const after = await Promise.all(Array.from({ length: 50 }, () => call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": k.key } })));
    expect(after.every((r) => r.status === 401)).toBe(true);
  });

  it("API key: an expired key is refused", async () => {
    const u = await signup(s.credenceUrl, "kexp");
    const k = await newKey(u, { expiresInDays: 1 });
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": k.key } })).status).toBe(200);
    const pool = adminPool();
    await pool.query(`UPDATE credence.api_keys SET expires_at = now() - interval '1 second' WHERE id = $1`, [k.id]);
    await pool.end();
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": k.key } })).status).toBe(401);
  });

  it("session: revoking it kills its access token at Credence and at Portico immediately", async () => {
    const u = await signup(s.credenceUrl, "srev");
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: u.access })).status).toBe(200);
    expect((await call(s.credenceUrl, "DELETE", `/v1/sessions/${u.sessionId}`, { token: u.access })).status).toBe(204);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: u.access })).status).toBe(401);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: u.access })).status).toBe(401);
    // The JWT itself is still unexpired and correctly signed; only the live session check stops it.
    const exp = JSON.parse(Buffer.from(u.access.split(".")[1]!, "base64url").toString()).exp;
    expect(exp * 1000).toBeGreaterThan(Date.now());
  });

  it("session: you cannot revoke someone else's session (404, and it stays alive)", async () => {
    const a = await signup(s.credenceUrl, "sa");
    const b = await signup(s.credenceUrl, "sb");
    expect((await call(s.credenceUrl, "DELETE", `/v1/sessions/${b.sessionId}`, { token: a.access })).status).toBe(404);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: b.access })).status).toBe(200);
  });

  it("session: an expired session is refused even with an unexpired JWT", async () => {
    const u = await signup(s.credenceUrl, "sexp");
    const pool = adminPool();
    await pool.query(`UPDATE credence.sessions SET expires_at = now() - interval '1 second' WHERE id = $1`, [u.sessionId]);
    await pool.end();
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: u.access })).status).toBe(401);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: u.access })).status).toBe(401);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/refresh", { body: { refreshToken: u.refresh } })).status).toBe(401);
  });

  it("disabled user: every live session stops working", async () => {
    const u = await signup(s.credenceUrl, "dis");
    const pool = adminPool();
    await pool.query(`UPDATE credence.users SET disabled_at = now() WHERE id = $1`, [u.userId]);
    await pool.end();
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: u.access })).status).toBe(401);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: u.access })).status).toBe(401);
  });

  it("membership removal takes effect at the gateway on the next request (role read fresh)", async () => {
    const owner = await signup(s.credenceUrl, "mo");
    const member = await signup(s.credenceUrl, "mm");
    await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/members`, { token: owner.access, body: { email: member.email, role: "member" } });
    const sw = await call(s.credenceUrl, "POST", "/v1/auth/switch-org", { token: member.access, body: { orgId: owner.orgId } });
    expect(sw.status).toBe(200);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: sw.body.accessToken })).status).toBe(200);
    await call(s.credenceUrl, "DELETE", `/v1/orgs/${owner.orgId}/members/${member.userId}`, { token: owner.access });
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: sw.body.accessToken })).status).toBe(403);
  });
});
