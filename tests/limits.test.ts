/**
 * INV-10 (rate) and INV-11 (quota) under parallel load on one key, including two gateway replicas
 * sharing the key, which an in-process limiter would get wrong.
 */
import crypto from "node:crypto";
import fc from "fast-check";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildPortico } from "../src/portico/app.js";
import { admit, takeToken } from "../src/portico/limiter.js";
import { PORTICO_URL } from "./helpers/env.js";
import { adminPool, base, call, GATEWAY_SECRET, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
let gwPool: pg.Pool;
beforeAll(async () => {
  s = await startStack();
  gwPool = new pg.Pool({ connectionString: PORTICO_URL, max: 50 });
});
afterAll(async () => {
  await gwPool.end();
  await s.close();
});

async function keyFor(opts: Record<string, unknown>) {
  const u = await signup(s.credenceUrl, "lim");
  const r = await call(s.credenceUrl, "POST", `/v1/orgs/${u.orgId}/keys`, { token: u.access, body: { name: "load", scopes: ["echo:read"], ...opts } });
  expect(r.status).toBe(201);
  return { u, key: r.body.key as string, id: r.body.id as string };
}

const hit = (url: string, key: string) => call(url, "GET", "/api/echo/load", { headers: { "x-api-key": key } });

describe("rate limit (token bucket in Postgres)", () => {
  it("200 parallel requests on one key with burst 20 at 1/s: admitted ≤ 20 + 1·t", async () => {
    const { key } = await keyFor({ burst: 20, ratePerSec: 1 });
    const t0 = performance.now();
    const res = await Promise.all(Array.from({ length: 200 }, () => hit(s.porticoUrl, key)));
    const elapsed = (performance.now() - t0) / 1000;
    const ok = res.filter((r) => r.status === 200).length;
    const limited = res.filter((r) => r.status === 429);
    expect(ok).toBeGreaterThanOrEqual(20);
    expect(ok).toBeLessThanOrEqual(20 + Math.ceil(elapsed * 1));
    expect(ok + limited.length).toBe(200);
    expect(limited[0]!.body.error.code).toBe("RATE_LIMITED");
    expect(Number(limited[0]!.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
  });

  it("two gateway replicas share one bucket: combined admitted ≤ burst + rate·t", async () => {
    const second = await buildPortico({ ...s.portico.cfgForTests(), databaseUrl: PORTICO_URL });
    await second.app.listen({ port: 0, host: "127.0.0.1" });
    const url2 = base(second.app);
    const { key } = await keyFor({ burst: 30, ratePerSec: 2 });
    const t0 = performance.now();
    const res = await Promise.all(Array.from({ length: 300 }, (_, i) => hit(i % 2 ? s.porticoUrl : url2, key)));
    const elapsed = (performance.now() - t0) / 1000;
    const ok = res.filter((r) => r.status === 200).length;
    expect(ok).toBeGreaterThanOrEqual(30);
    expect(ok).toBeLessThanOrEqual(30 + Math.ceil(elapsed * 2));
    await second.close();
  });

  it("the bucket refills at the configured rate", async () => {
    const { key } = await keyFor({ burst: 2, ratePerSec: 5 });
    await Promise.all([hit(s.porticoUrl, key), hit(s.porticoUrl, key)]);
    expect((await hit(s.porticoUrl, key)).status).toBe(429);
    await new Promise((r) => setTimeout(r, 450)); // ≥ 2 tokens at 5/s
    expect((await hit(s.porticoUrl, key)).status).toBe(200);
  });

  it("property: for random burst/rate/concurrency, direct SQL never admits more than burst + rate·t", async () => {
    await fc.assert(
      fc.asyncProperty(fc.integer({ min: 1, max: 40 }), fc.double({ min: 0.5, max: 20, noNaN: true }), fc.integer({ min: 1, max: 150 }), async (burst, rate, n) => {
        const bucket = `test:${crypto.randomUUID()}`;
        const t0 = performance.now();
        const r = await Promise.all(Array.from({ length: n }, () => takeToken(gwPool, bucket, burst, rate)));
        const elapsed = (performance.now() - t0) / 1000;
        const ok = r.filter((x) => x.allowed).length;
        expect(ok).toBeLessThanOrEqual(burst + Math.ceil(rate * elapsed));
        expect(ok).toBeGreaterThanOrEqual(Math.min(n, burst));
      }),
      { numRuns: 25 },
    );
  });
});

describe("quotas (row-locked counters)", () => {
  it("200 parallel requests against a key quota of 37: exactly 37 admitted, counter = 37", async () => {
    const { key, id } = await keyFor({ burst: 10_000, ratePerSec: 10_000, dailyQuota: 37 });
    const res = await Promise.all(Array.from({ length: 200 }, () => hit(s.porticoUrl, key)));
    expect(res.filter((r) => r.status === 200).length).toBe(37);
    const denied = res.filter((r) => r.status === 429);
    expect(denied.length).toBe(163);
    expect(denied[0]!.body.error.code).toBe("QUOTA_EXCEEDED");
    const pool = adminPool();
    const { rows } = await pool.query(`SELECT used FROM portico.quota_counters WHERE subject = $1`, [`key:${id}`]);
    await pool.end();
    expect(rows[0].used).toBe(37);
  });

  it("org quota across two keys: exactly the org limit is admitted and both-or-neither holds", async () => {
    const u = await signup(s.credenceUrl, "orgq");
    const pool = adminPool();
    await pool.query(`UPDATE credence.orgs SET api_daily_quota = 25 WHERE id = $1`, [u.orgId]);
    const mk = async () => (await call(s.credenceUrl, "POST", `/v1/orgs/${u.orgId}/keys`, { token: u.access, body: { name: "k", scopes: ["echo:read"], burst: 10_000, ratePerSec: 10_000, dailyQuota: 20 } })).body;
    const [k1, k2] = [await mk(), await mk()];
    const res = await Promise.all(Array.from({ length: 120 }, (_, i) => hit(s.porticoUrl, i % 2 ? k1.key : k2.key)));
    expect(res.filter((r) => r.status === 200).length).toBe(25);
    const c = await pool.query(`SELECT subject, used FROM portico.quota_counters WHERE org_id = $1`, [u.orgId]);
    await pool.end();
    const by = Object.fromEntries(c.rows.map((r) => [r.subject, r.used]));
    expect(by[`org:${u.orgId}`]).toBe(25);
    // Requests denied by the org quota did not leak into the key counters.
    expect(by[`key:${k1.id}`] + by[`key:${k2.id}`]).toBe(25);
    expect(by[`key:${k1.id}`]).toBeLessThanOrEqual(20);
    expect(by[`key:${k2.id}`]).toBeLessThanOrEqual(20);
  });

  it("rate-limited requests do not consume quota", async () => {
    const { key, id } = await keyFor({ burst: 5, ratePerSec: 0.5, dailyQuota: 1000 });
    const res = await Promise.all(Array.from({ length: 100 }, () => hit(s.porticoUrl, key)));
    const ok = res.filter((r) => r.status === 200).length;
    const pool = adminPool();
    const { rows } = await pool.query(`SELECT used FROM portico.quota_counters WHERE subject = $1`, [`key:${id}`]);
    await pool.end();
    expect(rows[0].used).toBe(ok);
  });

  it("admit(): quota 0 admits nothing; null means unlimited but still counts", async () => {
    const org = crypto.randomUUID();
    const k = crypto.randomUUID();
    expect((await admit(gwPool, org, k, 0, null)).allowed).toBe(false);
    const r = await Promise.all(Array.from({ length: 30 }, () => admit(gwPool, org, k, null, null)));
    expect(r.every((x) => x.allowed)).toBe(true);
    expect(Math.max(...r.map((x) => x.orgUsed))).toBe(30);
  });
});

describe("JWT callers", () => {
  it("are rate limited per user per org", async () => {
    const st = await startStack({ portico: { jwtUserRate: { ratePerSec: 1, burst: 5 } } });
    const u = await signup(st.credenceUrl, "jwtrate");
    const res = await Promise.all(Array.from({ length: 40 }, () => call(st.porticoUrl, "GET", "/api/echo/x", { token: u.access })));
    const ok = res.filter((r) => r.status === 200).length;
    expect(ok).toBeGreaterThanOrEqual(5);
    expect(ok).toBeLessThanOrEqual(7);
    await st.close();
  });
});

void GATEWAY_SECRET;
