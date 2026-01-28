/**
 * Identity flows built on the existing sessions, tokens and audit chain: email verification,
 * password reset, TOTP two-factor with recovery codes. Emailed tokens and recovery codes are stored
 * as SHA-256 only; the TOTP secret is sealed with the KEK.
 */
import crypto from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { open, randomAlnum, randomToken, seal, sha256 } from "../../shared/crypto.js";
import { withContext } from "../../shared/db.js";
import { AppError, conflict, unauthenticated } from "../../shared/errors.js";
import { appendAudit } from "../audit.js";
import { authenticate, clientIp, type Ctx } from "../context.js";
import { verifyMfaChallenge } from "../mfa.js";
import { hashPassword, verifyPassword } from "../passwords.js";
import { createSession } from "../sessions.js";
import { throttle } from "../throttle.js";
import { base32Encode, newSecret, otpauthUri, verifyTotp } from "../totp.js";
import { sendPair } from "./auth.js";

const Email = z.string().trim().toLowerCase().max(254).email();
const Password = z.string().min(12).max(128);
const TokenBody = z.object({ token: z.string().min(10).max(200) }).strict();

const VERIFY_TTL_S = 24 * 3600;
const RESET_TTL_S = 3600;
const RECOVERY_COUNT = 10;

async function storeToken(ctx: Ctx, userId: string, kind: "verify_email" | "reset_password", ttl: number): Promise<string> {
  const token = randomToken();
  await withContext(ctx.pool, { userId }, async (tx) => {
    // A new link replaces older unused ones of the same kind.
    await tx.query(`UPDATE credence.user_tokens SET used_at = now() WHERE user_id = $1 AND kind = $2 AND used_at IS NULL`, [userId, kind]);
    await tx.query(
      `INSERT INTO credence.user_tokens (id, user_id, kind, token_hash, expires_at) VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))`,
      [crypto.randomUUID(), userId, kind, sha256(token), ttl],
    );
  });
  return token;
}

export async function issueVerification(ctx: Ctx, userId: string, email: string, requestId: string, ip: string): Promise<void> {
  const token = await storeToken(ctx, userId, "verify_email", VERIFY_TTL_S);
  const link = `${ctx.cfg.publicUrl}/console/verify-email?token=${token}`;
  ctx.mail.send({ to: email, subject: "Verify your Credence email", text: `Open this link to verify your email (valid 24 hours): ${link}`, link });
  await appendAudit(ctx.pool, { userId, actorUserId: userId, action: "email.verification_sent", ip, requestId });
}

function recoveryCode(): string {
  const c = randomAlnum(10);
  return `${c.slice(0, 5)}-${c.slice(5)}`;
}
const normRecovery = (c: string) => c.toLowerCase().replace(/[^a-z0-9]/g, "");

/** Replaces all recovery codes; returns the plaintext set once. */
async function newRecoveryCodes(tx: import("../../shared/db.js").Tx, userId: string): Promise<string[]> {
  await tx.query(`DELETE FROM credence.recovery_codes WHERE user_id = $1`, [userId]);
  const codes = Array.from({ length: RECOVERY_COUNT }, recoveryCode);
  for (const c of codes) {
    await tx.query(`INSERT INTO credence.recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)`, [crypto.randomUUID(), userId, sha256(normRecovery(c))]);
  }
  return codes;
}

/** Accepts an authenticator code (replay-protected per 30 s step) or a single-use recovery code. */
async function checkSecondFactor(ctx: Ctx, userId: string, code: string): Promise<"totp" | "recovery" | null> {
  return withContext(ctx.pool, { userId }, async (tx) => {
    const { rows } = await tx.query(`SELECT totp_secret, totp_last_step FROM credence.users WHERE id = $1 AND totp_enabled_at IS NOT NULL FOR UPDATE`, [userId]);
    const u = rows[0];
    if (!u) return null;
    const c = code.trim();
    if (/^\d{6}$/.test(c)) {
      const step = verifyTotp(open(ctx.cfg.kek, u.totp_secret), c);
      if (step === null || (u.totp_last_step !== null && step <= Number(u.totp_last_step))) return null;
      await tx.query(`UPDATE credence.users SET totp_last_step = $2 WHERE id = $1`, [userId, step]);
      return "totp";
    }
    const r = await tx.query(`UPDATE credence.recovery_codes SET used_at = now() WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, [userId, sha256(normRecovery(c))]);
    return r.rowCount ? "recovery" : null;
  });
}

async function confirmPassword(ctx: Ctx, userId: string, password: string): Promise<void> {
  const { rows } = await withContext(ctx.pool, { userId }, (tx) => tx.query(`SELECT password_hash FROM credence.users WHERE id = $1`, [userId]));
  if (!rows[0] || !(await verifyPassword(rows[0].password_hash, password))) throw new AppError(403, "PASSWORD_INCORRECT", "Password is incorrect");
}

export function accountRoutes(app: FastifyInstance, ctx: Ctx): void {
  const meta = (req: import("fastify").FastifyRequest) => ({ ip: clientIp(ctx, req), requestId: String(req.id) });

  // ---- email verification
  app.post("/v1/auth/verify-email", async (req) => {
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.recoveryPerIp, m.ip);
    const { token } = TokenBody.parse(req.body);
    const { rows } = await ctx.pool.query(`SELECT credence.consume_user_token($1, 'verify_email') AS user_id`, [sha256(token)]);
    const userId: string | null = rows[0]?.user_id ?? null;
    if (!userId) throw new AppError(400, "TOKEN_INVALID", "This link is invalid or has expired");
    await withContext(ctx.pool, { userId }, async (tx) => {
      await tx.query(`UPDATE credence.users SET email_verified_at = COALESCE(email_verified_at, now()) WHERE id = $1`, [userId]);
      await appendAudit(tx, { userId, actorUserId: userId, action: "email.verified", ...m });
    });
    return { verified: true };
  });

  app.post("/v1/auth/verify-email/resend", async (req, reply) => {
    const p = await authenticate(ctx, req);
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.recoveryPerAccount, `verify:${p.userId}`);
    const { rows } = await withContext(ctx.pool, { userId: p.userId }, (tx) => tx.query(`SELECT email, email_verified_at FROM credence.users WHERE id = $1`, [p.userId]));
    if (rows[0].email_verified_at) return reply.send({ sent: false, verified: true });
    await issueVerification(ctx, p.userId, rows[0].email, m.requestId, m.ip);
    return reply.status(202).send({ sent: true, verified: false });
  });

  // ---- password reset
  app.post("/v1/auth/password/forgot", async (req, reply) => {
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.recoveryPerIp, m.ip);
    const { email } = z.object({ email: Email }).strict().parse(req.body);
    await throttle(ctx.pool, ctx.cfg.throttle.recoveryPerAccount, `reset:${email}`);
    // Same answer whether or not the address exists (no enumeration).
    const { rows } = await ctx.pool.query(`SELECT id, disabled FROM credence.user_for_login($1)`, [email]);
    const u = rows[0];
    if (u && !u.disabled) {
      const token = await storeToken(ctx, u.id, "reset_password", RESET_TTL_S);
      const link = `${ctx.cfg.publicUrl}/console/reset-password?token=${token}`;
      ctx.mail.send({ to: email, subject: "Reset your Credence password", text: `Open this link to choose a new password (valid 1 hour): ${link}`, link });
      await appendAudit(ctx.pool, { userId: u.id, action: "password.reset_requested", ...m });
    }
    return reply.status(202).send({ ok: true });
  });

  app.post("/v1/auth/password/reset", async (req) => {
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.recoveryPerIp, m.ip);
    const { token, password } = z.object({ token: z.string().min(10).max(200), password: Password }).strict().parse(req.body);
    const passwordHash = await hashPassword(password);
    const { rows } = await ctx.pool.query(`SELECT credence.consume_user_token($1, 'reset_password') AS user_id`, [sha256(token)]);
    const userId: string | null = rows[0]?.user_id ?? null;
    if (!userId) throw new AppError(400, "TOKEN_INVALID", "This link is invalid or has expired");
    const revoked = await withContext(ctx.pool, { userId }, async (tx) => {
      // The mailbox was proven, so the address counts as verified too.
      await tx.query(`UPDATE credence.users SET password_hash = $2, email_verified_at = COALESCE(email_verified_at, now()) WHERE id = $1`, [userId, passwordHash]);
      const s = await tx.query(`UPDATE credence.sessions SET revoked_at = now(), revoke_reason = 'password_reset' WHERE user_id = $1 AND revoked_at IS NULL`, [userId]);
      await tx.query(`UPDATE credence.refresh_tokens SET used_at = COALESCE(used_at, now()) WHERE user_id = $1`, [userId]);
      await tx.query(`UPDATE credence.user_tokens SET used_at = now() WHERE user_id = $1 AND kind = 'reset_password' AND used_at IS NULL`, [userId]);
      await appendAudit(tx, { userId, actorUserId: userId, action: "password.reset", metadata: { sessionsRevoked: s.rowCount ?? 0 }, ...m });
      return s.rowCount ?? 0;
    });
    return { reset: true, sessionsRevoked: revoked };
  });

  // ---- second factor at login
  app.post("/v1/auth/login/mfa", async (req, reply) => {
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.loginPerIp, m.ip);
    const body = z.object({ mfaToken: z.string().max(600), code: z.string().min(6).max(32) }).strict().parse(req.body);
    const ch = verifyMfaChallenge(ctx.cfg.kek, body.mfaToken);
    if (!ch) throw unauthenticated();
    await throttle(ctx.pool, ctx.cfg.throttle.mfaPerAccount, ch.u);
    const used = await checkSecondFactor(ctx, ch.u, body.code);
    if (!used) {
      await appendAudit(ctx.pool, { userId: ch.u, action: "auth.mfa_failed", ...m });
      throw unauthenticated();
    }
    if (used === "recovery") await appendAudit(ctx.pool, { userId: ch.u, actorUserId: ch.u, action: "mfa.recovery_used", ...m });
    const pair = await createSession(ctx, ch.u, { ip: m.ip, userAgent: req.headers["user-agent"] ?? null, requestId: m.requestId, orgId: ch.o });
    return sendPair(ctx, reply, pair, ch.c);
  });

  // ---- manage two-factor (signed in)
  app.get("/v1/me/mfa", async (req) => {
    const p = await authenticate(ctx, req);
    return withContext(ctx.pool, { userId: p.userId }, async (tx) => {
      const u = await tx.query(`SELECT totp_enabled_at FROM credence.users WHERE id = $1`, [p.userId]);
      const c = await tx.query(`SELECT count(*)::int AS n FROM credence.recovery_codes WHERE user_id = $1 AND used_at IS NULL`, [p.userId]);
      return { enabled: !!u.rows[0].totp_enabled_at, recoveryCodesRemaining: c.rows[0].n as number };
    });
  });

  app.post("/v1/me/mfa/setup", async (req) => {
    const p = await authenticate(ctx, req);
    const secret = newSecret();
    const email = await withContext(ctx.pool, { userId: p.userId }, async (tx) => {
      const { rows } = await tx.query(`SELECT email, totp_enabled_at FROM credence.users WHERE id = $1 FOR UPDATE`, [p.userId]);
      if (rows[0].totp_enabled_at) throw conflict("Two-factor is already on");
      await tx.query(`UPDATE credence.users SET totp_secret = $2 WHERE id = $1`, [p.userId, seal(ctx.cfg.kek, secret)]);
      return rows[0].email as string;
    });
    return { secret: base32Encode(secret), otpauthUri: otpauthUri("Credence", email, secret) };
  });

  app.post("/v1/me/mfa/enable", async (req) => {
    const p = await authenticate(ctx, req);
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.mfaPerAccount, p.userId);
    const { code } = z.object({ code: z.string().regex(/^\d{6}$/) }).strict().parse(req.body);
    const codes = await withContext(ctx.pool, { userId: p.userId }, async (tx) => {
      const { rows } = await tx.query(`SELECT totp_secret, totp_enabled_at FROM credence.users WHERE id = $1 FOR UPDATE`, [p.userId]);
      const u = rows[0];
      if (u.totp_enabled_at) throw conflict("Two-factor is already on");
      if (!u.totp_secret) throw new AppError(400, "NO_SETUP", "Start setup first");
      const step = verifyTotp(open(ctx.cfg.kek, u.totp_secret), code);
      if (step === null) throw new AppError(400, "CODE_INVALID", "That code is not valid");
      await tx.query(`UPDATE credence.users SET totp_enabled_at = now(), totp_last_step = $2 WHERE id = $1`, [p.userId, step]);
      const c = await newRecoveryCodes(tx, p.userId);
      await appendAudit(tx, { userId: p.userId, actorUserId: p.userId, action: "mfa.enabled", ...m });
      return c;
    });
    return { enabled: true, recoveryCodes: codes };
  });

  app.post("/v1/me/mfa/disable", async (req) => {
    const p = await authenticate(ctx, req);
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.mfaPerAccount, p.userId);
    const { password } = z.object({ password: z.string().min(1).max(128) }).strict().parse(req.body);
    await confirmPassword(ctx, p.userId, password);
    await withContext(ctx.pool, { userId: p.userId }, async (tx) => {
      await tx.query(`UPDATE credence.users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = NULL WHERE id = $1`, [p.userId]);
      await tx.query(`DELETE FROM credence.recovery_codes WHERE user_id = $1`, [p.userId]);
      await appendAudit(tx, { userId: p.userId, actorUserId: p.userId, action: "mfa.disabled", ...m });
    });
    return { enabled: false };
  });

  app.post("/v1/me/mfa/recovery-codes", async (req) => {
    const p = await authenticate(ctx, req);
    const m = meta(req);
    await throttle(ctx.pool, ctx.cfg.throttle.mfaPerAccount, p.userId);
    const { password } = z.object({ password: z.string().min(1).max(128) }).strict().parse(req.body);
    await confirmPassword(ctx, p.userId, password);
    const codes = await withContext(ctx.pool, { userId: p.userId }, async (tx) => {
      const { rows } = await tx.query(`SELECT totp_enabled_at FROM credence.users WHERE id = $1`, [p.userId]);
      if (!rows[0].totp_enabled_at) throw conflict("Two-factor is off");
      const c = await newRecoveryCodes(tx, p.userId);
      await appendAudit(tx, { userId: p.userId, actorUserId: p.userId, action: "mfa.recovery_regenerated", ...m });
      return c;
    });
    return { recoveryCodes: codes };
  });
}
