import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { adminPool, call, PASSWORD, signup, startStack, uniqueEmail, type Stack } from "./helpers/stack.js";
import { buildCredence } from "../src/credence/app.js";
import { credenceConfig, base } from "./helpers/stack.js";

let s: Stack;
beforeAll(async () => {
  s = await startStack();
});
afterAll(async () => s.close());

describe("sign-up and login (FR-1, INV-1)", () => {
  it("stores only an Argon2id hash, never the password", async () => {
    const u = await signup(s.credenceUrl, "argon");
    const pool = adminPool();
    const { rows } = await pool.query(`SELECT password_hash FROM credence.users WHERE id = $1`, [u.userId]);
    await pool.end();
    expect(rows[0].password_hash).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=1\$/);
    expect(rows[0].password_hash).not.toContain(PASSWORD);
  });

  it("the database itself refuses a non-Argon2id hash (bcrypt or plaintext)", async () => {
    const pool = adminPool();
    for (const bad of ["$2b$12$abcdefghijklmnopqrstuuJ0Zs0/6P1o5i5e3mRgdQfTt7u8E9iW6", "plaintext-password"]) {
      await expect(
        pool.query(`INSERT INTO credence.users (id, email, name, password_hash) VALUES (gen_random_uuid(), $1, 'x', $2)`, [uniqueEmail("bad"), bad]),
      ).rejects.toThrow(/users_password_hash_check/);
    }
    await pool.end();
  });

  it("signup gives a personal org with the owner role and a working token pair", async () => {
    const u = await signup(s.credenceUrl, "owner");
    const me = await call(s.credenceUrl, "GET", "/v1/me", { token: u.access });
    expect(me.status).toBe(200);
    expect(me.body.orgs).toHaveLength(1);
    expect(me.body.orgs[0].role).toBe("owner");
    expect(me.body.session.orgId).toBe(u.orgId);
  });

  it("login: wrong password and unknown email give the identical 401 body", async () => {
    const u = await signup(s.credenceUrl, "enum");
    const a = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: "wrong password 123" } });
    const b = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: uniqueEmail("nobody"), password: "wrong password 123" } });
    expect(a.status).toBe(401);
    expect(b.status).toBe(401);
    const strip = (x: { error: { requestId: string } }) => ({ ...x.error, requestId: undefined });
    expect(strip(a.body)).toEqual(strip(b.body));
  });

  it("login succeeds with the right password and records session.created in the user's chain", async () => {
    const u = await signup(s.credenceUrl, "login");
    const r = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: PASSWORD } });
    expect(r.status).toBe(200);
    expect(r.body.accessToken.split(".")).toHaveLength(3);
    expect(r.body.refreshToken).toMatch(/^crt_/);
    const audit = await call(s.credenceUrl, "GET", "/v1/me/audit", { token: r.body.accessToken });
    expect(audit.body.entries.map((e: { action: string }) => e.action)).toContain("session.created");
  });

  it("rejects short passwords and unknown fields (strict schemas)", async () => {
    const short = await call(s.credenceUrl, "POST", "/v1/auth/signup", { body: { email: uniqueEmail(), password: "short", name: "x" } });
    expect(short.status).toBe(400);
    expect(short.body.error.code).toBe("VALIDATION_FAILED");
    const extra = await call(s.credenceUrl, "POST", "/v1/auth/signup", { body: { email: uniqueEmail(), password: PASSWORD, name: "x", isPlatformAdmin: true } });
    expect(extra.status).toBe(400);
  });

  it("duplicate signup is refused (409)", async () => {
    const u = await signup(s.credenceUrl, "dup");
    const r = await call(s.credenceUrl, "POST", "/v1/auth/signup", { body: { email: u.email, password: PASSWORD, name: "again" } });
    expect(r.status).toBe(409);
  });

  it("browser mode: refresh token only in an HttpOnly SameSite=Strict cookie, never in the body", async () => {
    const r = await call(s.credenceUrl, "POST", "/v1/auth/signup", { body: { email: uniqueEmail("cookie"), password: PASSWORD, name: "c", useCookie: true } });
    expect(r.status).toBe(201);
    expect(r.body.refreshToken).toBeUndefined();
    const cookie = r.headers.get("set-cookie")!;
    expect(cookie).toMatch(/^credence_rt=crt_/);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Path=/v1/auth");
    const token = cookie.split(";")[0]!;
    // Without the CSRF header the cookie is ignored.
    const noCsrf = await call(s.credenceUrl, "POST", "/v1/auth/refresh", { headers: { cookie: token }, body: {} });
    expect(noCsrf.status).toBe(401);
    const ok = await call(s.credenceUrl, "POST", "/v1/auth/refresh", { headers: { cookie: token, "x-csrf": "1" }, body: {} });
    expect(ok.status).toBe(200);
    expect(ok.body.refreshToken).toBeUndefined();
  });

  it("logout revokes the session; logout-all revokes every session", async () => {
    const u = await signup(s.credenceUrl, "logout");
    const second = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: PASSWORD } });
    expect((await call(s.credenceUrl, "POST", "/v1/auth/logout", { token: u.access })).status).toBe(204);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: u.access })).status).toBe(401);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: second.body.accessToken })).status).toBe(200);
    const all = await call(s.credenceUrl, "POST", "/v1/auth/logout-all", { token: second.body.accessToken });
    expect(all.body.revoked).toBe(1);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: second.body.accessToken })).status).toBe(401);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/refresh", { body: { refreshToken: second.body.refreshToken } })).status).toBe(401);
  });

  it("login throttle: per-account fixed window in Postgres returns 429 with retry-after", async () => {
    const c = await buildCredence(credenceConfig({ throttle: {
      loginPerIp: { name: "login:ip:t", limit: 1000, windowSeconds: 60 },
      loginPerAccount: { name: "login:account:t", limit: 3, windowSeconds: 60 },
      signupPerIp: { name: "signup:ip:t", limit: 1000, windowSeconds: 60 },
      recoveryPerIp: { name: "recovery:ip:t", limit: 1000, windowSeconds: 60 },
      recoveryPerAccount: { name: "recovery:account:t", limit: 1000, windowSeconds: 60 },
      mfaPerAccount: { name: "mfa:account:t", limit: 1000, windowSeconds: 60 },
    } }));
    await c.app.listen({ port: 0, host: "127.0.0.1" });
    const url = base(c.app);
    const email = uniqueEmail("throttle");
    const codes: number[] = [];
    for (let i = 0; i < 5; i++) codes.push((await call(url, "POST", "/v1/auth/login", { body: { email, password: "nope nope nope" } })).status);
    expect(codes).toEqual([401, 401, 401, 429, 429]);
    const r = await call(url, "POST", "/v1/auth/login", { body: { email, password: "nope nope nope" } });
    expect(Number(r.headers.get("retry-after"))).toBeGreaterThan(0);
    await c.close();
  });
});
