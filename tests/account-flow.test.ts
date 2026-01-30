import path from "node:path";
import { fetch as ufetch } from "undici";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildCredence } from "../src/credence/app.js";
import { base32Decode, base32Encode, hotp, stepAt } from "../src/credence/totp.js";
import { adminPool, base, call, credenceConfig, PASSWORD, signup, startStack, uniqueEmail, type Stack } from "./helpers/stack.js";

let s: Stack;
beforeAll(async () => {
  s = await startStack();
});
afterAll(async () => s.close());

const outbox = () => s.credence.ctx.mail.outbox;
const lastMail = (to: string) => [...outbox()].reverse().find((m) => m.to === to);
const tokenOf = (link: string) => new URL(link).searchParams.get("token")!;
const codeAt = (secret: string, stepOffset = 0) => hotp(base32Decode(secret), stepAt(Date.now()) + stepOffset);

describe("TOTP (RFC 6238)", () => {
  it("matches the RFC 6238 SHA-1 test vector and round-trips base32", () => {
    const secret = Buffer.from("12345678901234567890");
    expect(hotp(secret, Math.floor(59 / 30))).toBe("287082"); // 94287082 truncated to 6 digits
    expect(hotp(secret, Math.floor(1111111109 / 30))).toBe("081804");
    expect(base32Decode(base32Encode(secret)).equals(secret)).toBe(true);
  });
});

describe("email verification", () => {
  it("signup mails a link without blocking; the link verifies once; only a hash is stored", async () => {
    const u = await signup(s.credenceUrl, "verify");
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: u.access })).body.user.emailVerified).toBe(false);
    const mail = lastMail(u.email)!;
    expect(mail.link).toContain("/console/verify-email?token=");
    const token = tokenOf(mail.link!);

    const pool = adminPool();
    const { rows } = await pool.query(`SELECT encode(token_hash, 'hex') AS h FROM credence.user_tokens WHERE user_id = $1`, [u.userId]);
    await pool.end();
    expect(rows).toHaveLength(1);
    expect(rows[0].h).not.toContain(token);

    expect((await call(s.credenceUrl, "POST", "/v1/auth/verify-email", { body: { token } })).status).toBe(200);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: u.access })).body.user.emailVerified).toBe(true);
    const again = await call(s.credenceUrl, "POST", "/v1/auth/verify-email", { body: { token } });
    expect(again.status).toBe(400);
    expect(again.body.error.code).toBe("TOKEN_INVALID");
    expect((await call(s.credenceUrl, "POST", "/v1/auth/verify-email", { body: { token: "not-a-real-token-at-all" } })).status).toBe(400);
    const audit = await call(s.credenceUrl, "GET", "/v1/me/audit", { token: u.access });
    expect(audit.body.entries.map((e: { action: string }) => e.action)).toEqual(expect.arrayContaining(["email.verification_sent", "email.verified"]));
  });

  it("resend replaces the old link; a verified user is told so", async () => {
    const u = await signup(s.credenceUrl, "resend");
    const first = tokenOf(lastMail(u.email)!.link!);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/verify-email/resend", { token: u.access })).status).toBe(202);
    const second = tokenOf(lastMail(u.email)!.link!);
    expect(second).not.toBe(first);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/verify-email", { body: { token: first } })).status).toBe(400);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/verify-email", { body: { token: second } })).status).toBe(200);
    const r = await call(s.credenceUrl, "POST", "/v1/auth/verify-email/resend", { token: u.access });
    expect(r.body).toEqual({ sent: false, verified: true });
    expect((await call(s.credenceUrl, "POST", "/v1/auth/verify-email/resend")).status).toBe(401);
  });
});

describe("password reset", () => {
  it("answers identically for unknown and known addresses; unknown sends no mail", async () => {
    const u = await signup(s.credenceUrl, "forgot");
    const ghost = uniqueEmail("ghost");
    const before = outbox().length;
    const a = await call(s.credenceUrl, "POST", "/v1/auth/password/forgot", { body: { email: ghost } });
    expect(outbox().length).toBe(before);
    const b = await call(s.credenceUrl, "POST", "/v1/auth/password/forgot", { body: { email: u.email } });
    expect(outbox().length).toBe(before + 1);
    expect([a.status, a.body]).toEqual([b.status, b.body]);
    expect(a.status).toBe(202);
  });

  it("reset sets the new password, signs out everywhere, and the link works once", async () => {
    const u = await signup(s.credenceUrl, "reset");
    await call(s.credenceUrl, "POST", "/v1/auth/password/forgot", { body: { email: u.email } });
    const token = tokenOf(lastMail(u.email)!.link!);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/password/reset", { body: { token, password: "short" } })).status).toBe(400);

    const NEW = "a brand new passphrase 42";
    const r = await call(s.credenceUrl, "POST", "/v1/auth/password/reset", { body: { token, password: NEW } });
    expect(r.status).toBe(200);
    expect(r.body.sessionsRevoked).toBeGreaterThanOrEqual(1);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: u.access })).status).toBe(401);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/refresh", { body: { refreshToken: u.refresh } })).status).toBe(401);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: PASSWORD } })).status).toBe(401);
    const login = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: NEW } });
    expect(login.status).toBe(200);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/password/reset", { body: { token, password: NEW + "x" } })).status).toBe(400);
    const audit = await call(s.credenceUrl, "GET", "/v1/me/audit", { token: login.body.accessToken });
    expect(audit.body.entries.map((e: { action: string }) => e.action)).toEqual(expect.arrayContaining(["password.reset_requested", "password.reset"]));
  });

  it("an expired link is refused", async () => {
    const u = await signup(s.credenceUrl, "expired");
    await call(s.credenceUrl, "POST", "/v1/auth/password/forgot", { body: { email: u.email } });
    const token = tokenOf(lastMail(u.email)!.link!);
    const pool = adminPool();
    await pool.query(`UPDATE credence.user_tokens SET expires_at = now() - interval '1 minute' WHERE user_id = $1`, [u.userId]);
    await pool.end();
    expect((await call(s.credenceUrl, "POST", "/v1/auth/password/reset", { body: { token, password: "another long passphrase" } })).status).toBe(400);
  });

  it("forgot-password is rate limited per address", async () => {
    const c = await buildCredence(credenceConfig({ throttle: { ...credenceConfig().throttle, recoveryPerAccount: { name: "recovery:account:t2", limit: 2, windowSeconds: 60 } } }));
    await c.app.listen({ port: 0, host: "127.0.0.1" });
    const email = uniqueEmail("rl");
    const codes: number[] = [];
    for (let i = 0; i < 4; i++) codes.push((await call(base(c.app), "POST", "/v1/auth/password/forgot", { body: { email } })).status);
    expect(codes).toEqual([202, 202, 429, 429]);
    await c.close();
  });
});

describe("two-factor (authenticator app and recovery codes)", () => {
  async function enable(tag: string) {
    const u = await signup(s.credenceUrl, tag);
    const setup = await call(s.credenceUrl, "POST", "/v1/me/mfa/setup", { token: u.access });
    expect(setup.body.otpauthUri).toMatch(/^otpauth:\/\/totp\//);
    const bad = await call(s.credenceUrl, "POST", "/v1/me/mfa/enable", { token: u.access, body: { code: "000000" } });
    if (codeAt(setup.body.secret) !== "000000") expect(bad.status).toBe(400);
    const en = await call(s.credenceUrl, "POST", "/v1/me/mfa/enable", { token: u.access, body: { code: codeAt(setup.body.secret) } });
    expect(en.status).toBe(200);
    return { u, secret: setup.body.secret as string, codes: en.body.recoveryCodes as string[] };
  }

  it("setup, enable, then login needs the second factor; codes cannot be replayed", async () => {
    const { u, secret, codes } = await enable("mfa");
    expect(codes).toHaveLength(10);
    const status = await call(s.credenceUrl, "GET", "/v1/me/mfa", { token: u.access });
    expect(status.body).toEqual({ enabled: true, recoveryCodesRemaining: 10 });

    const pool = adminPool();
    const row = (await pool.query(`SELECT totp_secret FROM credence.users WHERE id = $1`, [u.userId])).rows[0];
    const stored = (await pool.query(`SELECT encode(code_hash, 'hex') AS h FROM credence.recovery_codes WHERE user_id = $1`, [u.userId])).rows.map((r) => r.h).join(",");
    await pool.end();
    expect(row.totp_secret.toString("utf8")).not.toContain(secret); // sealed, not plain base32
    for (const c of codes) expect(stored).not.toContain(c.replace("-", ""));

    const step1 = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: PASSWORD } });
    expect(step1.status).toBe(200);
    expect(step1.body.mfaRequired).toBe(true);
    expect(step1.body.accessToken).toBeUndefined();
    expect(step1.body.refreshToken).toBeUndefined();

    expect((await call(s.credenceUrl, "POST", "/v1/auth/login/mfa", { body: { mfaToken: step1.body.mfaToken, code: "123456" } })).status).toBe(401);
    expect((await call(s.credenceUrl, "POST", "/v1/auth/login/mfa", { body: { mfaToken: "forged.token", code: "123456" } })).status).toBe(401);

    const good = codeAt(secret, 1); // a later step than the one used to enable
    const ok = await call(s.credenceUrl, "POST", "/v1/auth/login/mfa", { body: { mfaToken: step1.body.mfaToken, code: good } });
    expect(ok.status).toBe(200);
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: ok.body.accessToken })).body.user.mfaEnabled).toBe(true);
    const replay = await call(s.credenceUrl, "POST", "/v1/auth/login/mfa", { body: { mfaToken: step1.body.mfaToken, code: good } });
    expect(replay.status).toBe(401);
  });

  it("a recovery code logs in once and is then spent; new codes replace the old", async () => {
    const { u, codes } = await enable("recov");
    const login = () => call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: PASSWORD } });
    const r1 = await call(s.credenceUrl, "POST", "/v1/auth/login/mfa", { body: { mfaToken: (await login()).body.mfaToken, code: codes[0] } });
    expect(r1.status).toBe(200);
    const r2 = await call(s.credenceUrl, "POST", "/v1/auth/login/mfa", { body: { mfaToken: (await login()).body.mfaToken, code: codes[0] } });
    expect(r2.status).toBe(401);
    expect((await call(s.credenceUrl, "GET", "/v1/me/mfa", { token: r1.body.accessToken })).body.recoveryCodesRemaining).toBe(9);

    expect((await call(s.credenceUrl, "POST", "/v1/me/mfa/recovery-codes", { token: r1.body.accessToken, body: { password: "wrong password here" } })).status).toBe(403);
    const regen = await call(s.credenceUrl, "POST", "/v1/me/mfa/recovery-codes", { token: r1.body.accessToken, body: { password: PASSWORD } });
    expect(regen.body.recoveryCodes).toHaveLength(10);
    const r3 = await call(s.credenceUrl, "POST", "/v1/auth/login/mfa", { body: { mfaToken: (await login()).body.mfaToken, code: codes[1] } });
    expect(r3.status).toBe(401); // an old code no longer works
    const audit = await call(s.credenceUrl, "GET", "/v1/me/audit", { token: r1.body.accessToken });
    expect(audit.body.entries.map((e: { action: string }) => e.action)).toEqual(expect.arrayContaining(["mfa.enabled", "mfa.recovery_used", "mfa.recovery_regenerated", "auth.mfa_failed"]));
  });

  it("disabling needs the password and returns login to a single step", async () => {
    const { u } = await enable("off");
    expect((await call(s.credenceUrl, "POST", "/v1/me/mfa/disable", { token: u.access, body: { password: "nope nope nope nope" } })).status).toBe(403);
    expect((await call(s.credenceUrl, "POST", "/v1/me/mfa/disable", { token: u.access, body: { password: PASSWORD } })).status).toBe(200);
    const login = await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: PASSWORD } });
    expect(login.body.accessToken).toBeTruthy();
    expect(login.body.mfaRequired).toBeUndefined();
  });

  it("second-factor guesses are throttled per account", async () => {
    const c = await buildCredence(credenceConfig({ throttle: { ...credenceConfig().throttle, mfaPerAccount: { name: "mfa:account:t2", limit: 3, windowSeconds: 60 } } }));
    await c.app.listen({ port: 0, host: "127.0.0.1" });
    const url = base(c.app);
    const u = await signup(url, "mfarl");
    const sec = (await call(url, "POST", "/v1/me/mfa/setup", { token: u.access })).body.secret as string;
    // enable consumes one throttle slot
    expect((await call(url, "POST", "/v1/me/mfa/enable", { token: u.access, body: { code: codeAt(sec) } })).status).toBe(200);
    const ch = (await call(url, "POST", "/v1/auth/login", { body: { email: u.email, password: PASSWORD } })).body.mfaToken;
    const codes: number[] = [];
    for (let i = 0; i < 4; i++) codes.push((await call(url, "POST", "/v1/auth/login/mfa", { body: { mfaToken: ch, code: "111111" } })).status);
    expect(codes).toEqual([401, 401, 429, 429]);
    await c.close();
  });
});

describe("unknown addresses and public pages", () => {
  it("unknown page requests go to the console; API paths keep the JSON 404", async () => {
    const page = await ufetch(`${s.credenceUrl}/no/such/page`, { headers: { accept: "text/html" }, redirect: "manual" });
    expect(page.status).toBe(302);
    expect(page.headers.get("location")).toBe("/console/");
    const api = await call(s.credenceUrl, "GET", "/v1/nope", { headers: { accept: "text/html" } });
    expect(api.status).toBe(404);
  });

  it("serves Explore, Pricing, About, Contact and Docs, each with a console call to action", async () => {
    const c = await buildCredence(credenceConfig({ landingDir: path.resolve("public/landing") }));
    await c.app.listen({ port: 0, host: "127.0.0.1" });
    for (const p of ["explore", "pricing", "about", "contact", "docs"]) {
      const r = await call(base(c.app), "GET", `/${p}.html`);
      expect(r.status, p).toBe(200);
      expect(r.body, p).toContain("/console/");
      expect(r.body, p).not.toMatch(/<script>/); // CSP allows only hashed inline scripts from the landing page
    }
    const landing = await call(base(c.app), "GET", "/");
    expect(landing.body).toContain("pricing.html");
    await c.close();
  });
});
