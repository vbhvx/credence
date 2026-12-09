import crypto from "node:crypto";

/** 256-bit random token, base64url (43 chars). Used for refresh tokens and API-key secrets. */
export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

const ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";
/** Lowercase alphanumeric id with rejection sampling (no modulo bias). */
export function randomAlnum(length: number): string {
  let out = "";
  while (out.length < length) {
    for (const b of crypto.randomBytes(length * 2)) {
      if (b < 252 && out.length < length) out += ALNUM[b % 36];
    }
  }
  return out;
}

export function sha256(data: string | Buffer): Buffer {
  return crypto.createHash("sha256").update(data).digest();
}

/**
 * Constant-time equality for secrets (INV-6). Both sides are first reduced to fixed-length HMACs
 * under a per-process random key, so the comparison never short-circuits on length and
 * crypto.timingSafeEqual always sees two 32-byte buffers.
 */
const compareKey = crypto.randomBytes(32);
export function constantTimeEqual(a: string | Buffer, b: string | Buffer): boolean {
  const ha = crypto.createHmac("sha256", compareKey).update(a).digest();
  const hb = crypto.createHmac("sha256", compareKey).update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

/** AES-256-GCM sealed box: iv(12) || tag(16) || ciphertext. Used for signing keys at rest. */
export function seal(key: Buffer, plaintext: Buffer): Buffer {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]);
}

export function open(key: Buffer, box: Buffer): Buffer {
  const d = crypto.createDecipheriv("aes-256-gcm", key, box.subarray(0, 12));
  d.setAuthTag(box.subarray(12, 28));
  return Buffer.concat([d.update(box.subarray(28)), d.final()]);
}
