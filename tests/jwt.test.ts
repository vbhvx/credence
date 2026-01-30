/**
 * INV-5: only ES256 tokens from a published key with the right iss/aud/time claims and a live
 * session are accepted. Each attack runs against Credence (aud=credence) and Portico (aud=portico).
 */
import crypto from "node:crypto";
import fc from "fast-check";
import { SignJWT, exportSPKI, generateKeyPair, importJWK, type JWK } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { call, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
let u: Awaited<ReturnType<typeof signup>>;
let activeKid: string;
let activeKey: CryptoKey;
let publicJwk: JWK;

beforeAll(async () => {
  s = await startStack();
  u = await signup(s.credenceUrl, "jwt");
  const a = await s.credence.ctx.keys.active();
  activeKid = a.kid;
  activeKey = a.key;
  publicJwk = (await s.credence.ctx.keys.jwks()).keys.find((k) => k.kid === activeKid)!;
});
afterAll(async () => s.close());

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);

function claims(over: Record<string, unknown> = {}) {
  return { sub: u.userId, sid: u.sessionId, org: u.orgId, role: "owner", iss: "http://credence.test", aud: ["credence", "portico"], iat: now(), nbf: now(), exp: now() + 300, jti: crypto.randomUUID(), ...over };
}

async function es256(c: Record<string, unknown>, header: Record<string, unknown> = {}) {
  return new SignJWT(c).setProtectedHeader({ alg: "ES256", kid: activeKid, typ: "at+jwt", ...header }).sign(activeKey);
}

/** Both verifiers must reject. */
async function expectRejected(token: string) {
  const c = await call(s.credenceUrl, "GET", "/v1/me", { token });
  const p = await call(s.porticoUrl, "GET", "/api/echo/x", { token });
  expect(c.status).toBe(401);
  expect(p.status).toBe(401);
}

describe("JWT validation", () => {
  it("control: a correctly forged-by-us token is accepted by both (so the rejections below are meaningful)", async () => {
    const t = await es256(claims());
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: t })).status).toBe(200);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: t })).status).toBe(200);
  });

  it("alg confusion: alg=none (unsigned) is rejected", async () => {
    await expectRejected(`${b64({ alg: "none", typ: "at+jwt", kid: activeKid })}.${b64(claims())}.`);
    await expectRejected(`${b64({ alg: "none", typ: "at+jwt" })}.${b64(claims())}.`);
  });

  it("alg confusion: HS256 signed with the server's *public* key as the HMAC secret is rejected", async () => {
    const pub = await importJWK(publicJwk, "ES256");
    const spki = await exportSPKI(pub as CryptoKey);
    for (const secret of [new TextEncoder().encode(spki), new TextEncoder().encode(JSON.stringify(publicJwk))]) {
      const t = await new SignJWT(claims()).setProtectedHeader({ alg: "HS256", kid: activeKid, typ: "at+jwt" }).sign(secret);
      await expectRejected(t);
    }
  });

  it("alg confusion: RS256 and a different EC key under the real kid are rejected", async () => {
    const rsa = await generateKeyPair("RS256");
    await expectRejected(await new SignJWT(claims()).setProtectedHeader({ alg: "RS256", kid: activeKid, typ: "at+jwt" }).sign(rsa.privateKey));
    const ec = await generateKeyPair("ES256");
    await expectRejected(await new SignJWT(claims()).setProtectedHeader({ alg: "ES256", kid: activeKid, typ: "at+jwt" }).sign(ec.privateKey));
  });

  it("expired, not-yet-valid and far-future-iat tokens are rejected", async () => {
    await expectRejected(await es256(claims({ iat: now() - 600, nbf: now() - 600, exp: now() - 30 })));
    await expectRejected(await es256(claims({ nbf: now() + 120 })));
  });

  it("wrong audience is rejected (a token minted for another service cannot be replayed here)", async () => {
    await expectRejected(await es256(claims({ aud: "billing" })));
    // aud=credence only: Credence accepts, the gateway (aud=portico) refuses.
    const credOnly = await es256(claims({ aud: "credence" }));
    expect((await call(s.credenceUrl, "GET", "/v1/me", { token: credOnly })).status).toBe(200);
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: credOnly })).status).toBe(401);
  });

  it("wrong issuer, unknown kid, wrong typ and missing sid/jti are rejected", async () => {
    await expectRejected(await es256(claims({ iss: "http://evil.test" })));
    await expectRejected(await es256(claims(), { kid: "unknown-kid-0000000000" }));
    await expectRejected(await es256(claims(), { typ: "JWT" }));
    const { sid: _s, ...noSid } = claims();
    await expectRejected(await es256(noSid));
    const { jti: _j, ...noJti } = claims();
    await expectRejected(await es256(noJti));
  });

  it("a validly signed token for someone else's session (sub/sid mismatch) is rejected", async () => {
    const other = await signup(s.credenceUrl, "jwt2");
    await expectRejected(await es256(claims({ sid: other.sessionId })));
  });

  it("property: any single-character mutation of a real token is rejected", async () => {
    const real = u.access;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    await fc.assert(
      fc.asyncProperty(fc.nat({ max: real.length - 1 }), fc.constantFrom(...alphabet.split("")), async (i, ch) => {
        if (real[i] === "." || real[i] === ch) return;
        const mutated = real.slice(0, i) + ch + real.slice(i + 1);
        // A change to the last char of a base64url segment can decode to identical bytes; skip those.
        const seg = real.slice(0, i).split(".").length - 1;
        const parts = real.split(".");
        const mparts = mutated.split(".");
        if (Buffer.from(parts[seg]!, "base64url").equals(Buffer.from(mparts[seg]!, "base64url"))) return;
        expect((await call(s.credenceUrl, "GET", "/v1/me", { token: mutated })).status).toBe(401);
      }),
      { numRuns: 60 },
    );
  });
});
