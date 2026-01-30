/**
 * INV-6: secret comparisons are constant-time and never short-circuit on length; login does the
 * same Argon2id work for unknown accounts as for known ones (no enumeration by timing).
 */
import crypto from "node:crypto";
import argon2 from "argon2";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { constantTimeEqual } from "../src/shared/crypto.js";
import { call, signup, startStack, uniqueEmail, type Stack } from "./helpers/stack.js";

let s: Stack;
beforeAll(async () => {
  s = await startStack();
});
afterAll(async () => s.close());

describe("constant-time comparison", () => {
  it("always calls crypto.timingSafeEqual on two 32-byte digests, whatever the input lengths", () => {
    const spy = vi.spyOn(crypto, "timingSafeEqual");
    const cases: [string, string][] = [["a", "a"], ["a", "b"], ["", "x".repeat(1000)], ["short", "much longer value"], ["same-prefix-1", "same-prefix-2"]];
    for (const [a, b] of cases) {
      const before = spy.mock.calls.length;
      expect(constantTimeEqual(a, b)).toBe(a === b);
      expect(spy.mock.calls.length).toBe(before + 1);
      const [x, y] = spy.mock.calls.at(-1)! as [Buffer, Buffer];
      expect(x.length).toBe(32);
      expect(y.length).toBe(32);
    }
    spy.mockRestore();
  });

  it("source check: no secret is compared with === or Buffer.equals in auth paths", async () => {
    const fs = await import("node:fs/promises");
    for (const f of ["src/portico/auth.ts", "src/shared/gateway-signature.ts", "src/credence/sessions.ts"]) {
      const src = await fs.readFile(f, "utf8");
      expect(src).not.toMatch(/secret_hash\s*===|\.equals\(\s*(k\.)?secret_hash/);
      expect(src).not.toMatch(/sig\s*===|signature\s*===/);
    }
  });

  it("gateway: an unknown key prefix still performs the digest compare (no fast path)", async () => {
    const spy = vi.spyOn(crypto, "timingSafeEqual");
    const fake = `crd_${"z".repeat(12)}_${"A".repeat(43)}`;
    // Portico runs in this process, so the spy sees its comparisons.
    const before = spy.mock.calls.length;
    const r = await call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": fake } });
    expect(r.status).toBe(401);
    expect(spy.mock.calls.length).toBeGreaterThan(before);
    spy.mockRestore();
  });
});

describe("login timing (no account enumeration)", () => {
  it("unknown email still runs exactly one Argon2id verify", async () => {
    const spy = vi.spyOn(argon2, "verify");
    await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: uniqueEmail("ghost"), password: "whatever whatever" } });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(String(spy.mock.calls[0]![0])).toMatch(/^\$argon2id\$/);
    spy.mockRestore();
  });

  it("measured: median latency for unknown email is within 35% of wrong-password latency", async () => {
    const u = await signup(s.credenceUrl, "timing");
    const time = async (email: string) => {
      const t = performance.now();
      await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email, password: "wrong password 123" } });
      return performance.now() - t;
    };
    await time(u.email);
    await time(uniqueEmail("warm"));
    const known: number[] = [];
    const unknown: number[] = [];
    for (let i = 0; i < 9; i++) {
      known.push(await time(u.email));
      unknown.push(await time(uniqueEmail("ghost")));
    }
    const med = (a: number[]) => a.sort((x, y) => x - y)[Math.floor(a.length / 2)]!;
    const ratio = med(unknown) / med(known);
    expect(ratio).toBeGreaterThan(0.65);
    expect(ratio).toBeLessThan(1.35);
  });
});
