/**
 * INV-8: tenant isolation enforced by Postgres for the runtime roles, tested by *logging in* as
 * those roles (Latch's test used SET ROLE from a superuser connection instead).
 */
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { APP_URL, PORTICO_URL } from "./helpers/env.js";
import { adminPool, call, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
let app: pg.Pool;
let portico: pg.Pool;
let A: Awaited<ReturnType<typeof signup>>;
let B: Awaited<ReturnType<typeof signup>>;
let keyB: string;

beforeAll(async () => {
  s = await startStack();
  app = new pg.Pool({ connectionString: APP_URL, max: 2 });
  portico = new pg.Pool({ connectionString: PORTICO_URL, max: 2 });
  A = await signup(s.credenceUrl, "rlsA");
  B = await signup(s.credenceUrl, "rlsB");
  const k = await call(s.credenceUrl, "POST", `/v1/orgs/${B.orgId}/keys`, { token: B.access, body: { name: "b-key", scopes: ["echo:read"] } });
  keyB = k.body.id;
});
afterAll(async () => {
  await app.end();
  await portico.end();
  await s.close();
});

async function asTenant<T>(pool: pg.Pool, ctx: { user?: string; org?: string }, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const c = await pool.connect();
  try {
    await c.query("BEGIN");
    await c.query("SELECT set_config('app.user_id', $1, true), set_config('app.org_id', $2, true)", [ctx.user ?? "", ctx.org ?? ""]);
    return await fn(c);
  } finally {
    await c.query("ROLLBACK");
    c.release();
  }
}

describe("database roles", () => {
  it("runtime roles log in as themselves and are NOSUPERUSER NOBYPASSRLS non-owners", async () => {
    for (const [pool, name] of [[app, "credence_app"], [portico, "portico_app"]] as const) {
      const { rows } = await pool.query(`SELECT current_user AS u, r.rolsuper, r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user`);
      expect(rows[0]).toEqual({ u: name, rolsuper: false, rolbypassrls: false });
      const owned = await pool.query(`SELECT count(*)::int AS n FROM pg_tables WHERE schemaname IN ('credence','portico') AND tableowner = current_user`);
      expect(owned.rows[0].n).toBe(0);
    }
  });

  it("every table with tenant or user data has RLS enabled (allow-list for the rest)", async () => {
    const pool = adminPool();
    const { rows } = await pool.query(`SELECT n.nspname || '.' || c.relname AS t, c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('credence','portico') AND c.relkind = 'r' ORDER BY 1`);
    await pool.end();
    const noRls = rows.filter((r) => !r.relrowsecurity).map((r) => r.t);
    // Non-tenant tables: signing keys (platform), throttle (hashed ids), buckets (ids only), migrations.
    expect(noRls.sort()).toEqual(["credence.auth_throttle", "credence.schema_migrations", "credence.signing_keys", "portico.rate_buckets"]);
  });

  it("the cross-tenant paths are exactly the reviewed SECURITY DEFINER functions", async () => {
    const pool = adminPool();
    const { rows } = await pool.query(`SELECT n.nspname || '.' || p.proname AS f FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname IN ('credence','portico') AND p.prosecdef ORDER BY 1`);
    await pool.end();
    expect(rows.map((r) => r.f)).toEqual([
      "credence.audit_append", "credence.consume_user_token", "credence.lookup_api_key", "credence.member_role", "credence.refresh_lookup",
      "credence.session_status", "credence.touch_api_keys", "credence.user_for_login", "credence.user_id_by_email", "portico.admit",
    ]);
  });

  it("there is no bypass switch: setting Latch-style app.bypass_rls changes nothing", async () => {
    const n = await asTenant(app, { org: A.orgId }, async (c) => {
      await c.query("SELECT set_config('app.bypass_rls', 'on', true)");
      return (await c.query(`SELECT count(*)::int AS n FROM credence.api_keys WHERE org_id = $1`, [B.orgId])).rows[0].n;
    });
    expect(n).toBe(0);
  });
});

describe("tenant isolation as credence_app", () => {
  it("with org A context, org B's keys, memberships, audit and org row are invisible", async () => {
    const r = await asTenant(app, { user: A.userId, org: A.orgId }, async (c) => ({
      keys: (await c.query(`SELECT * FROM credence.api_keys WHERE org_id = $1`, [B.orgId])).rowCount,
      allKeys: (await c.query(`SELECT org_id FROM credence.api_keys`)).rows.filter((x) => x.org_id !== A.orgId).length,
      members: (await c.query(`SELECT * FROM credence.memberships WHERE org_id = $1`, [B.orgId])).rowCount,
      audit: (await c.query(`SELECT * FROM credence.audit_log WHERE org_id = $1`, [B.orgId])).rowCount,
      org: (await c.query(`SELECT * FROM credence.orgs WHERE id = $1`, [B.orgId])).rowCount,
      userB: (await c.query(`SELECT * FROM credence.users WHERE id = $1`, [B.userId])).rowCount,
      sessionsB: (await c.query(`SELECT * FROM credence.sessions WHERE user_id = $1`, [B.userId])).rowCount,
    }));
    expect(r).toEqual({ keys: 0, allKeys: 0, members: 0, audit: 0, org: 0, userB: 0, sessionsB: 0 });
  });

  it("control: with org B context, B's rows are visible (the filter is RLS, not missing data)", async () => {
    const n = await asTenant(app, { user: B.userId, org: B.orgId }, async (c) => (await c.query(`SELECT * FROM credence.api_keys WHERE org_id = $1`, [B.orgId])).rowCount);
    expect(n).toBe(1);
  });

  it("writes across tenants: UPDATE and DELETE touch 0 rows; INSERT is rejected by WITH CHECK", async () => {
    await asTenant(app, { user: A.userId, org: A.orgId }, async (c) => {
      expect((await c.query(`UPDATE credence.api_keys SET revoked_at = now() WHERE id = $1`, [keyB])).rowCount).toBe(0);
      expect((await c.query(`DELETE FROM credence.memberships WHERE org_id = $1`, [B.orgId])).rowCount).toBe(0);
      await c.query("SAVEPOINT s");
      await expect(c.query(`INSERT INTO credence.memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')`, [B.orgId, A.userId])).rejects.toThrow(/row-level security/);
      await c.query("ROLLBACK TO SAVEPOINT s");
      await expect(
        c.query(`INSERT INTO credence.api_keys (id, org_id, prefix, secret_hash, name) VALUES (gen_random_uuid(), $1, 'aaaaaaaaaaaa', sha256('x'), 'evil')`, [B.orgId]),
      ).rejects.toThrow(/row-level security/);
    });
    const pool = adminPool();
    const k = await pool.query(`SELECT revoked_at FROM credence.api_keys WHERE id = $1`, [keyB]);
    expect(k.rows[0].revoked_at).toBeNull();
    await pool.end();
  });

  it("with no context at all, no tenant rows are visible", async () => {
    const r = await asTenant(app, {}, async (c) => ({
      keys: (await c.query(`SELECT count(*)::int AS n FROM credence.api_keys`)).rows[0].n,
      users: (await c.query(`SELECT count(*)::int AS n FROM credence.users`)).rows[0].n,
      orgs: (await c.query(`SELECT count(*)::int AS n FROM credence.orgs`)).rows[0].n,
      audit: (await c.query(`SELECT count(*)::int AS n FROM credence.audit_log`)).rows[0].n,
      quota: (await c.query(`SELECT count(*)::int AS n FROM portico.quota_counters`)).rows[0].n,
    }));
    expect(r).toEqual({ keys: 0, users: 0, orgs: 0, audit: 0, quota: 0 });
  });

  it("context does not leak across pooled connections (transaction-scoped set_config)", async () => {
    const c = await app.connect();
    await c.query("BEGIN");
    await c.query("SELECT set_config('app.org_id', $1, true)", [B.orgId]);
    await c.query("COMMIT");
    const n = (await c.query(`SELECT count(*)::int AS n FROM credence.api_keys`)).rows[0].n;
    c.release();
    expect(n).toBe(0);
  });
});

describe("portico_app privileges", () => {
  it("cannot read credence tables directly, only call the definer functions", async () => {
    for (const t of ["credence.users", "credence.api_keys", "credence.sessions", "credence.audit_log", "credence.signing_keys"]) {
      await expect(portico.query(`SELECT 1 FROM ${t} LIMIT 1`)).rejects.toThrow(/permission denied/);
    }
    const { rows } = await portico.query(`SELECT org_id FROM credence.lookup_api_key('nonexistentx')`);
    expect(rows).toHaveLength(0);
  });

  it("cannot write quota counters except through admit()", async () => {
    await expect(portico.query(`UPDATE portico.quota_counters SET used = 0`)).rejects.toThrow(/permission denied/);
    await expect(portico.query(`INSERT INTO portico.quota_counters VALUES ('x', current_date, gen_random_uuid(), 0)`)).rejects.toThrow(/permission denied/);
  });

  it("credence_app cannot call gateway-only functions", async () => {
    await expect(app.query(`SELECT * FROM credence.lookup_api_key('x')`)).rejects.toThrow(/permission denied/);
    await expect(app.query(`SELECT * FROM portico.admit(gen_random_uuid(), null, 1, 1)`)).rejects.toThrow(/permission denied/);
  });
});

describe("tenant isolation over the API", () => {
  it("org A's admin cannot read, revoke or list org B's keys by guessing ids", async () => {
    expect((await call(s.credenceUrl, "GET", `/v1/orgs/${B.orgId}/keys`, { token: A.access })).status).toBe(404);
    expect((await call(s.credenceUrl, "DELETE", `/v1/orgs/${A.orgId}/keys/${keyB}`, { token: A.access })).status).toBe(404);
    expect((await call(s.credenceUrl, "DELETE", `/v1/orgs/${B.orgId}/keys/${keyB}`, { token: A.access })).status).toBe(404);
  });
});
