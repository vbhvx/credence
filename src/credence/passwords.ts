/**
 * Argon2id only (INV-1). The idea list (section 3) flags a bcrypt-vs-Argon2id inconsistency for
 * 12_Latch; Latch's code uses Argon2id, and so does this repo. bcrypt is rejected because it
 * truncates input at 72 bytes and is not memory-hard. Parameters match Latch (64 MiB, t=3, p=1),
 * which sits above the OWASP minimum (19 MiB, t=2, p=1).
 */
import argon2 from "argon2";

export const ARGON2_OPTIONS = { type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 1 } as const;

export function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, ARGON2_OPTIONS);
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

/**
 * A real Argon2id hash of a random string, computed once. Login for an unknown email verifies
 * against it, so "no such user" costs the same Argon2id work as "wrong password" (no timing oracle).
 */
let dummy: Promise<string> | null = null;
export function dummyHash(): Promise<string> {
  dummy ??= hashPassword(`dummy-${Math.random()}-${Date.now()}`);
  return dummy;
}
