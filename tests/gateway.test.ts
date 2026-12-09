import http from "node:http";
/**
 * INV-12 (header integrity), INV-13 (traceability) and gateway failure handling.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildPortico } from "../src/portico/app.js";
import { matchRoute, type RouteConfig } from "../src/portico/config.js";
import { sign } from "../src/shared/gateway-signature.js";
import { url as dbUrl } from "./helpers/env.js";
import { adminPool, base, call, GATEWAY_SECRET, PASSWORD, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
let owner: Awaited<ReturnType<typeof signup>>;
let key: { id: string; key: string };

beforeAll(async () => {
  s = await startStack();
  owner = await signup(s.credenceUrl, "gw");
  const r = await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/keys`, { token: owner.access, body: { name: "gw", scopes: ["echo:read"], burst: 1000, ratePerSec: 1000 } });
  key = r.body;
});
afterAll(async () => s.close());

const lastSeen = () => s.echo.seen.at(-1)!;

describe("header spoofing (INV-12)", () => {
  it("client-supplied identity headers never reach the upstream; the gateway's values do", async () => {
    const victim = await signup(s.credenceUrl, "victim");
    const r = await call(s.porticoUrl, "GET", "/api/echo/whoami", {
      headers: {
        "x-api-key": key.key,
        "x-portico-org": victim.orgId,
        "x-portico-subject": `user:${victim.userId}`,
        "x-portico-auth": "jwt",
        "x-portico-scopes": "admin:all",
        "x-portico-role": "owner",
        "x-portico-client-ip": "6.6.6.6",
        "x-portico-signature": "v1=deadbeef",
        "x-portico-ts": "9999999999",
        "x-credence-user": victim.userId,
        "x-forwarded-for": "6.6.6.6",
        forwarded: "for=6.6.6.6",
        "x-real-ip": "6.6.6.6",
      },
    });
    expect(r.status).toBe(200);
    expect(r.body.identity).toMatchObject({ auth: "api_key", org: owner.orgId, subject: `key:${key.id}`, scopes: "echo:read", role: "", clientIp: "127.0.0.1" });
    const h = lastSeen().headers;
    for (const n of ["x-credence-user", "x-forwarded-for", "forwarded", "x-real-ip"]) expect(h[n]).toBeUndefined();
    expect(JSON.stringify(h)).not.toContain(victim.orgId);
    expect(JSON.stringify(h)).not.toContain("6.6.6.6");
  });

  it("the credential is consumed at the edge and not forwarded to an authenticated upstream", async () => {
    const r = await call(s.porticoUrl, "GET", "/api/echo/x", { token: owner.access });
    expect(r.status).toBe(200);
    expect(r.body.receivedAuthorization).toBe("absent");
    expect(lastSeen().headers["x-api-key"]).toBeUndefined();
  });

  it("calling the upstream directly (bypassing the gateway) is refused", async () => {
    const r = await call(s.echoUrl, "GET", "/whoami", { headers: { "x-portico-org": owner.orgId, "x-portico-auth": "api_key" } });
    expect(r.status).toBe(401);
    expect(r.body.error.message).toMatch(/missing/);
  });

  it("a signature is bound to every identity header, the method, the path and the time", async () => {
    const h: Record<string, string> = {
      "x-request-id": "req-direct-0001",
      "x-portico-ts": String(Math.floor(Date.now() / 1000)),
      "x-portico-route": "echo",
      "x-portico-auth": "api_key",
      "x-portico-org": owner.orgId,
      "x-portico-subject": `key:${key.id}`,
      "x-portico-key-id": key.id,
      "x-portico-scopes": "echo:read",
      "x-portico-role": "",
      "x-portico-client-ip": "127.0.0.1",
    };
    const good = { ...h, "x-portico-signature": sign(GATEWAY_SECRET, "GET", "/whoami", h) };
    expect((await call(s.echoUrl, "GET", "/whoami", { headers: good })).status).toBe(200);
    // swap the org after signing
    expect((await call(s.echoUrl, "GET", "/whoami", { headers: { ...good, "x-portico-org": "00000000-0000-0000-0000-000000000000" } })).status).toBe(401);
    // replay to another path or method
    expect((await call(s.echoUrl, "GET", "/admin", { headers: good })).status).toBe(401);
    expect((await call(s.echoUrl, "DELETE", "/whoami", { headers: good })).status).toBe(401);
    // stale timestamp (signed correctly, but 2 minutes old)
    const old = { ...h, "x-portico-ts": String(Math.floor(Date.now() / 1000) - 120) };
    const r = await call(s.echoUrl, "GET", "/whoami", { headers: { ...old, "x-portico-signature": sign(GATEWAY_SECRET, "GET", "/whoami", old) } });
    expect(r.status).toBe(401);
    expect(r.body.error.message).toMatch(/stale/);
    // wrong secret
    expect((await call(s.echoUrl, "GET", "/whoami", { headers: { ...h, "x-portico-signature": sign("x".repeat(64), "GET", "/whoami", h) } })).status).toBe(401);
  });

  it("Credence trusts a forwarded client IP only when Portico signed it (login throttle can't be dodged)", async () => {
    const u = await signup(s.credenceUrl, "ipspoof");
    // Direct to Credence with forged headers: ignored, socket IP is used.
    await call(s.credenceUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: "wrong wrong wrong" }, headers: { "x-portico-client-ip": "6.6.6.6", "x-forwarded-for": "6.6.6.6", "x-portico-signature": "v1=00" } });
    // Through Portico with the same forged headers: stripped, Portico's signed value is used.
    await call(s.porticoUrl, "POST", "/v1/auth/login", { body: { email: u.email, password: "wrong wrong wrong" }, headers: { "x-portico-client-ip": "6.6.6.6", "x-forwarded-for": "6.6.6.6" } });
    const audit = await call(s.credenceUrl, "GET", "/v1/me/audit", { token: u.access });
    const fails = audit.body.entries.filter((e: { action: string }) => e.action === "auth.login_failed");
    expect(fails).toHaveLength(2);
    for (const f of fails) expect(f.ip).toBe("127.0.0.1");
  });
});

describe("request id (INV-13)", () => {
  it("one id from the client to the response, the upstream and the access log", async () => {
    const rid = "trace-echo-000000001";
    const r = await call(s.porticoUrl, "GET", "/api/echo/trace", { headers: { "x-api-key": key.key, "x-request-id": rid } });
    expect(r.headers.get("x-request-id")).toBe(rid);
    expect(r.body.requestId).toBe(rid);
    await s.portico.accessLog.flush();
    const pool = adminPool();
    const { rows } = await pool.query(`SELECT route_id, status, decision, key_id, org_id FROM portico.access_log WHERE request_id = $1`, [rid]);
    await pool.end();
    expect(rows).toEqual([{ route_id: "echo", status: 200, decision: "proxied", key_id: key.id, org_id: owner.orgId }]);
  });

  it("the same id lands in the Credence audit row when the request goes through the gateway", async () => {
    const rid = "trace-audit-00000002";
    const r = await call(s.porticoUrl, "POST", `/v1/orgs/${owner.orgId}/keys`, { token: owner.access, body: { name: "via-gw" }, headers: { "x-request-id": rid } });
    expect(r.status).toBe(201);
    expect(r.headers.get("x-request-id")).toBe(rid);
    const audit = await call(s.credenceUrl, "GET", `/v1/orgs/${owner.orgId}/audit?limit=5`, { token: owner.access });
    const entry = audit.body.entries.find((e: { request_id: string }) => e.request_id === rid);
    expect(entry.action).toBe("key.created");
    await s.portico.accessLog.flush();
    const pool = adminPool();
    const log = await pool.query(`SELECT route_id FROM portico.access_log WHERE request_id = $1`, [rid]);
    await pool.end();
    expect(log.rows[0].route_id).toBe("credence");
  });

  it("malformed inbound ids are replaced, never passed through", async () => {
    for (const bad of ["short", "has spaces in it", "x".repeat(200), "<script>alert(1)</script>"]) {
      const r = await call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": key.key, "x-request-id": bad } });
      const id = r.headers.get("x-request-id")!;
      expect(id).not.toBe(bad);
      expect(id).toMatch(/^req_[0-9a-f]{24}$/);
      expect(r.body.requestId).toBe(id);
    }
  });

  it("an id is generated when none is sent, and errors carry it too", async () => {
    const r = await call(s.porticoUrl, "GET", "/api/echo/x");
    expect(r.status).toBe(401);
    expect(r.body.error.requestId).toBe(r.headers.get("x-request-id"));
  });
});

describe("authorization at the edge", () => {
  it("a key without the route's scope gets 403", async () => {
    const r = await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/keys`, { token: owner.access, body: { name: "noscope", scopes: ["payments:read"] } });
    const res = await call(s.porticoUrl, "GET", "/api/echo/x", { headers: { "x-api-key": r.body.key } });
    expect(res.status).toBe(403);
  });

  it("a guest JWT is below the route's minRole (viewer) and gets 403", async () => {
    const g = await signup(s.credenceUrl, "guest");
    await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/members`, { token: owner.access, body: { email: g.email, role: "guest" } });
    const sw = await call(s.credenceUrl, "POST", "/v1/auth/switch-org", { token: g.access, body: { orgId: owner.orgId } });
    expect((await call(s.porticoUrl, "GET", "/api/echo/x", { token: sw.body.accessToken })).status).toBe(403);
  });

  it("api_key-only routes refuse JWTs; malformed credentials are 401", async () => {
    expect((await call(s.porticoUrl, "GET", "/api/slow/x", { token: owner.access })).status).toBe(401);
    const bad: Record<string, string>[] = [{ "x-api-key": "crd_short_x" }, { authorization: "Basic abc" }, { "x-api-key": "not-a-key" }];
    for (const h of bad) {
      expect((await call(s.porticoUrl, "GET", "/api/echo/x", { headers: h })).status).toBe(401);
    }
  });

  it("auth=none routes pass Authorization through (Credence does its own auth behind the gateway)", async () => {
    const r = await call(s.porticoUrl, "GET", "/v1/me", { token: owner.access });
    expect(r.status).toBe(200);
    expect(r.body.user.id).toBe(owner.userId);
    const login = await call(s.porticoUrl, "POST", "/v1/auth/login", { body: { email: owner.email, password: PASSWORD, useCookie: true } });
    expect(login.headers.get("set-cookie")).toMatch(/credence_rt=/);
  });
});

describe("failure handling", () => {
  it("bodies pass through intact; oversized bodies are 413", async () => {
    const body = { data: "y".repeat(5000) };
    const r = await call(s.porticoUrl, "POST", "/api/echo/x", { headers: { "x-api-key": key.key }, body });
    expect(r.body.bodyBytes).toBe(JSON.stringify(body).length);
    // Declare a 1.1 MB body; the gateway answers 413 from the header alone, before reading it.
    const status = await new Promise<number>((resolve, reject) => {
      const req = http.request(`${s.porticoUrl}/api/echo/x`, { method: "POST", headers: { "x-api-key": key.key, "content-type": "application/json", "content-length": 1_100_000 } }, (res) => {
        res.resume();
        resolve(res.statusCode!);
      });
      req.on("error", reject);
      req.flushHeaders();
    });
    expect(status).toBe(413);
  });

  it("slow upstream → 504; dead upstream → 502", async () => {
    const slow = await call(s.porticoUrl, "GET", "/api/slow/x?sleep=2000", { headers: { "x-api-key": key.key } });
    expect(slow.status).toBe(504);
    expect(slow.body.error.code).toBe("UPSTREAM_TIMEOUT");
    const dead = await call(s.porticoUrl, "GET", "/api/dead/x");
    expect(dead.status).toBe(502);
  });

  it("drill: with Postgres unreachable the gateway fails closed (503), it never admits unchecked", async () => {
    const routes = s.portico.cfgForTests().routes;
    const broken = await buildPortico({ ...s.portico.cfgForTests(), routes, databaseUrl: dbUrl("portico_app", "no_such_database") });
    await broken.app.listen({ port: 0, host: "127.0.0.1" });
    const before = s.echo.seen.length;
    const r = await call(base(broken.app), "GET", "/api/echo/x", { headers: { "x-api-key": key.key } });
    expect(r.status).toBe(503);
    expect(r.body.error.code).toBe("GATEWAY_UNAVAILABLE");
    expect(s.echo.seen.length).toBe(before); // nothing reached the upstream
    await broken.close();
  });

  it("/_portico paths are never proxied", async () => {
    expect((await call(s.porticoUrl, "GET", "/_portico/anything")).status).toBe(404);
    expect((await call(s.porticoUrl, "GET", "/_portico/routes")).status).toBe(401);
    const routes = await call(s.porticoUrl, "GET", "/_portico/routes", { token: owner.access });
    expect(routes.body.routes.map((r: RouteConfig) => r.id)).toContain("echo");
  });
});

describe("edge hardening", () => {
  it("dot segments are resolved before routing: they cannot reach an authenticated route without a credential", async () => {
    for (const p of ["/api/echo/../echo/x", "/v1/../api/echo/x", "/v1/%2e%2e/api/echo/x", "/x/./../api/echo/x"]) {
      const r = await call(s.porticoUrl, "GET", p);
      expect({ p, status: r.status }).toEqual({ p, status: 401 });
    }
    const before = s.echo.seen.length;
    await call(s.porticoUrl, "GET", "/v1/..%2Fapi/echo/x"); // encoded slash is not a separator: stays on the credence route
    expect(s.echo.seen.length).toBe(before);
  });

  it("Credence sends a strict CSP (no unsafe-inline scripts), nosniff, DENY framing and no-store on the API", async () => {
    const r = await call(s.credenceUrl, "GET", "/healthz");
    const csp = r.headers.get("content-security-policy")!;
    expect(csp).toMatch(/script-src 'self'/);
    expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
    expect(csp).toMatch(/frame-ancestors 'none'/);
    expect(r.headers.get("x-content-type-options")).toBe("nosniff");
    expect(r.headers.get("x-frame-options")).toBe("DENY");
    const me = await call(s.credenceUrl, "GET", "/v1/me", { token: owner.access });
    expect(me.headers.get("cache-control")).toBe("no-store");
  });

  it("no CORS: Credence never grants a cross-origin read", async () => {
    const r = await call(s.credenceUrl, "GET", "/v1/me", { token: owner.access, headers: { origin: "https://evil.example" } });
    expect(r.headers.get("access-control-allow-origin")).toBeNull();
  });
});

describe("route matching", () => {
  const routes = [
    { id: "root", prefix: "/" },
    { id: "api", prefix: "/api" },
    { id: "echo", prefix: "/api/echo" },
  ] as RouteConfig[];
  it("longest prefix wins, on segment boundaries only", () => {
    expect(matchRoute(routes, "/api/echo/x")?.id).toBe("echo");
    expect(matchRoute(routes, "/api/echo")?.id).toBe("echo");
    expect(matchRoute(routes, "/api/echoes")?.id).toBe("api");
    expect(matchRoute(routes, "/apix")?.id).toBe("root");
    expect(matchRoute([routes[2]!], "/other")).toBeNull();
  });
});
