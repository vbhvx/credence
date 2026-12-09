/**
 * INV-2 (single use) and INV-3 (reuse revokes the whole family).
 */
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { adminPool, call, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
beforeAll(async () => {
  s = await startStack();
});
afterAll(async () => s.close());

const refresh = (token: string) => call(s.credenceUrl, "POST", "/v1/auth/refresh", { body: { refreshToken: token } });

describe("refresh rotation", () => {
  it("each refresh returns a new refresh token and a working access token", async () => {
    const u = await signup(s.credenceUrl, "rot");
    const r1 = await refresh(u.refresh);
    expect(r1.status).toBe(200);
    expect(r1.body.refreshToken).not.toBe(u.refresh);
    expect(r1.body.sessionId).toBe(u.sessionId);
    const r2 = await refresh(r1.body.refreshToken);
    expect(r2.status).toBe(200);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: r2.body.accessToken })).status).toBe(200);
  });

  it("reusing a spent token revokes the family: the newest token, the access token and the session all die", async () => {
    const u = await signup(s.credenceUrl, "reuse");
    const r1 = await refresh(u.refresh); // legitimate client rotates
    expect(r1.status).toBe(200);
    const stolen = await refresh(u.refresh); // attacker replays the old one
    expect(stolen.status).toBe(401);
    expect((await refresh(r1.body.refreshToken)).status).toBe(401); // the legit newest token is dead too
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: r1.body.accessToken })).status).toBe(401);

    const pool = adminPool();
    const sess = await pool.query(`SELECT revoked_at, revoke_reason FROM credence.sessions WHERE id = $1`, [u.sessionId]);
    expect(sess.rows[0].revoked_at).not.toBeNull();
    expect(sess.rows[0].revoke_reason).toBe("refresh_reuse");
    const live = await pool.query(`SELECT count(*)::int AS n FROM credence.refresh_tokens WHERE session_id = $1 AND used_at IS NULL`, [u.sessionId]);
    expect(live.rows[0].n).toBe(0);
    const audit = await pool.query(`SELECT action FROM credence.audit_log WHERE user_id = $1 AND action = 'refresh.reuse_detected'`, [u.userId]);
    expect(audit.rowCount).toBe(1);
    await pool.end();
  });

  it("reuse in one session does not touch the user's other sessions", async () => {
    const u = await signup(s.credenceUrl, "iso");
    const other = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: "correct horse battery staple" } });
    await refresh(u.refresh);
    await refresh(u.refresh); // reuse in session A
    expect((await refresh(other.body.refreshToken)).status).toBe(200);
  });

  it("20 concurrent refreshes with one token: at most one succeeds, then the family is revoked", async () => {
    const u = await signup(s.credenceUrl, "race");
    const results = await Promise.all(Array.from({ length: 20 }, () => refresh(u.refresh)));
    const ok = results.filter((r) => r.status === 200);
    expect(ok.length).toBeLessThanOrEqual(1);
    expect(results.filter((r) => r.status === 401).length).toBe(20 - ok.length);
    // Losers count as reuse, so even the winner's new token must now fail.
    for (const w of ok) expect((await refresh(w.body.refreshToken)).status).toBe(401);
    const pool = adminPool();
    const issued = await pool.query(`SELECT count(*)::int AS n FROM credence.refresh_tokens WHERE session_id = $1`, [u.sessionId]);
    expect(issued.rows[0].n).toBe(1 + ok.length); // root + at most one child
    await pool.end();
  });

  it("garbage and unknown refresh tokens are 401", async () => {
    for (const t of ["", "crt_", "crt_" + "A".repeat(43), "not-a-token", "crt_" + "x".repeat(200)]) {
      expect((await refresh(t)).status).toBe(401);
    }
  });

  it("property: any sequence of honest refreshes and replays matches the model", async () => {
    // Model: a family is alive until any non-latest token is presented; only the latest works.
    await fc.assert(
      fc.asyncProperty(fc.array(fc.nat({ max: 5 }), { minLength: 1, maxLength: 8 }), async (picks) => {
        const u = await signup(s.credenceUrl, "prop");
        const issued = [u.refresh];
        let alive = true;
        for (const p of picks) {
          const idx = Math.min(p, issued.length - 1);
          const latest = idx === issued.length - 1;
          const r = await refresh(issued[idx]!);
          if (alive && latest) {
            expect(r.status).toBe(200);
            issued.push(r.body.refreshToken);
          } else {
            expect(r.status).toBe(401);
            alive = false;
          }
        }
      }),
      { numRuns: 15 },
    );
  });
});
