/**
 * One-command local stack: bootstrap + migrate a database, seed demo data (first run only), then
 * run Credence (:8401), the echo upstream (:8402) and Portico (:8400) in one process.
 *
 *   eval "$(bash scripts/pg-local.sh start)"; npm run build; npm run dev
 *   open http://127.0.0.1:8400/            landing (through the gateway)
 *   open http://127.0.0.1:8400/console     console
 *
 * Demo data only: invented people at example domains. Secrets for the dev DB are generated once
 * and kept in .dev-secrets.json (gitignored), so the signing keys stay decryptable across restarts.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { bootstrap, migrate } from "../db/migrate.js";
import { buildCredence } from "../src/credence/app.js";
import { defaultThrottle } from "../src/credence/config.js";
import { buildPortico } from "../src/portico/app.js";
import { loadRoutes } from "../src/portico/config.js";
import { buildEcho } from "../src/upstream/echo.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOST = process.env.CREDENCE_PGHOST ?? "/tmp";
const PORT = process.env.CREDENCE_PGPORT ?? "55502";
const DB = process.env.CREDENCE_DB ?? "credence_dev";
const url = (role: string, db = DB) => `postgres://${role}@/${db}?host=${encodeURIComponent(HOST)}&port=${PORT}`;
const P = { portico: Number(process.env.PORTICO_PORT ?? 8400), credence: Number(process.env.CREDENCE_PORT ?? 8401), echo: Number(process.env.ECHO_PORT ?? 8402) };

export const DEMO_PASSWORD = "demo password 2026";

function secrets(): { kek: string; gateway: string } {
  const f = path.join(root, ".dev-secrets.json");
  if (fs.existsSync(f)) return JSON.parse(fs.readFileSync(f, "utf8"));
  const s = { kek: crypto.randomBytes(32).toString("hex"), gateway: crypto.randomBytes(32).toString("hex") };
  fs.writeFileSync(f, JSON.stringify(s), { mode: 0o600 });
  return s;
}

async function ensureDb() {
  const c = new pg.Client({ connectionString: url("postgres", "postgres") });
  await c.connect();
  const { rowCount } = await c.query(`SELECT 1 FROM pg_database WHERE datname = $1`, [DB]);
  if (!rowCount) await c.query(`CREATE DATABASE ${DB}`);
  await c.end();
  await bootstrap(url("postgres"));
  await migrate(url("credence_owner"));
}

export async function startDevStack(opts: { seed?: boolean; quiet?: boolean } = {}) {
  await ensureDb();
  const sec = secrets();
  if (opts.quiet) process.env.LOG_LEVEL ??= "warn";
  const credence = await buildCredence({
    databaseUrl: url("credence_app"),
    kek: Buffer.from(sec.kek, "hex"),
    issuer: `http://127.0.0.1:${P.credence}`,
    audience: ["credence", "portico"],
    selfAudience: "credence",
    accessTtlSeconds: 300,
    refreshTtlSeconds: 14 * 86400,
    sessionTtlSeconds: 30 * 86400,
    cookieSecure: false, // plain http on localhost only
    gatewaySecret: sec.gateway,
    throttle: defaultThrottle(),
    publicUrl: `http://127.0.0.1:${P.credence}`,
    landingDir: path.join(root, "public/landing"),
    consoleDir: path.join(root, "web/dist"),
  });
  await credence.app.listen({ port: P.credence, host: "127.0.0.1" });
  const echo = buildEcho({ gatewaySecret: sec.gateway });
  await echo.listen({ port: P.echo, host: "127.0.0.1" });
  const portico = await buildPortico({
    databaseUrl: url("portico_app"),
    jwksUrl: `http://127.0.0.1:${P.credence}/.well-known/jwks.json`,
    issuer: `http://127.0.0.1:${P.credence}`,
    audience: "portico",
    gatewaySecret: sec.gateway,
    routes: loadRoutes(path.join(root, "config/portico.routes.json"), { ...process.env, ECHO_URL: `http://127.0.0.1:${P.echo}`, CREDENCE_URL: `http://127.0.0.1:${P.credence}` }),
    jwtUserRate: { ratePerSec: Number(process.env.JWT_USER_RATE_PER_SEC ?? 20), burst: Number(process.env.JWT_USER_BURST ?? 40) },
    accessLogFlushMs: 250,
  });
  await portico.app.listen({ port: P.portico, host: "127.0.0.1" });
  if (opts.seed !== false) await seed(`http://127.0.0.1:${P.portico}`, url("postgres"));
  return {
    urls: { portico: `http://127.0.0.1:${P.portico}`, credence: `http://127.0.0.1:${P.credence}`, echo: `http://127.0.0.1:${P.echo}` },
    gatewaySecret: sec.gateway,
    adminUrl: url("postgres"),
    async close() {
      await portico.close();
      await echo.close();
      await credence.close();
    },
  };
}

async function post(base: string, p: string, body: unknown, token?: string, extra: Record<string, string> = {}) {
  const res = await fetch(base + p, { method: "POST", headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}), ...extra }, body: JSON.stringify(body) });
  return { status: res.status, body: res.status === 204 ? null : await res.json() };
}

/** Demo data, created through the public API (via the gateway) so the audit log is real. */
async function seed(base: string, adminUrl: string) {
  const admin = new pg.Pool({ connectionString: adminUrl, max: 2 });
  try {
    const { rowCount } = await admin.query(`SELECT 1 FROM credence.users WHERE email = 'ines@tallowmere.example'`);
    if (rowCount) return;
    const people = [
      { email: "ines@tallowmere.example", name: "Ines Varga" },
      { email: "tomasz@tallowmere.example", name: "Tomasz Wrona" },
      { email: "adaeze@tallowmere.example", name: "Adaeze Obi" },
      { email: "rune@tallowmere.example", name: "Rune Halvorsen" },
      { email: "ops@credence.example", name: "Platform Ops" },
    ];
    const tokens: Record<string, { access: string; orgId: string; userId: string }> = {};
    for (const p of people) {
      const r = await post(base, "/v1/auth/signup", { ...p, password: DEMO_PASSWORD });
      tokens[p.email] = { access: r.body.accessToken, orgId: r.body.orgId, userId: r.body.user.id };
    }
    await admin.query(`UPDATE credence.users SET is_platform_admin = true WHERE email = 'ops@credence.example'`);
    const ines = tokens["ines@tallowmere.example"]!;
    const org = await post(base, "/v1/orgs", { name: "Tallowmere Payments (demo)", slug: "tallowmere-payments" }, ines.access);
    const orgId = org.body.id;
    await admin.query(`UPDATE credence.orgs SET plan = 'pro' WHERE id = $1`, [orgId]);
    for (const [email, role] of [["tomasz@tallowmere.example", "admin"], ["adaeze@tallowmere.example", "member"], ["rune@tallowmere.example", "viewer"]]) {
      await post(base, `/v1/orgs/${orgId}/members`, { email, role }, ines.access);
    }
    const sw = await post(base, "/v1/auth/switch-org", { orgId }, ines.access);
    const at = sw.body.accessToken;
    const k1 = await post(base, `/v1/orgs/${orgId}/keys`, { name: "payments-rail (staging)", scopes: ["echo:read", "payments:write"], ratePerSec: 50, burst: 100, dailyQuota: 50000 }, at);
    const k2 = await post(base, `/v1/orgs/${orgId}/keys`, { name: "reconciliation job", scopes: ["echo:read"], ratePerSec: 2, burst: 5, expiresInDays: 30 }, at);
    const k3 = await post(base, `/v1/orgs/${orgId}/keys`, { name: "old laptop key", scopes: ["echo:read"] }, at);
    for (let i = 0; i < 40; i++) await fetch(`${base}/api/echo/v1/payments?i=${i}`, { headers: { "x-api-key": k1.body.key } });
    for (let i = 0; i < 12; i++) await fetch(`${base}/api/echo/v1/statements`, { headers: { "x-api-key": k2.body.key } });
    await Promise.all(Array.from({ length: 6 }, () => fetch(`${base}/api/echo/v1/statements`, { headers: { "x-api-key": k2.body.key } })));
    await fetch(`${base}/api/echo/v1/payments`, { headers: { "x-api-key": k3.body.key } });
    await fetch(`${base}/v1/orgs/${orgId}/keys/${k3.body.id}`, { method: "DELETE", headers: { authorization: `Bearer ${at}` } });
    await fetch(`${base}/api/echo/v1/payments`, { headers: { "x-api-key": k3.body.key } }); // 401 after revoke
    await fetch(`${base}/api/echo/v1/payments`, { headers: { "x-api-key": "crd_aaaaaaaaaaaa_" + "B".repeat(43) } });
    for (let i = 0; i < 8; i++) await fetch(`${base}/api/echo/v1/me`, { headers: { authorization: `Bearer ${at}` } });
    await post(base, "/v1/auth/login", { email: "ines@tallowmere.example", password: "wrong password!" });
    await post(base, "/v1/auth/login", { email: "ines@tallowmere.example", password: DEMO_PASSWORD });
    console.log(`seeded demo org ${orgId}; sign in as ines@tallowmere.example / "${DEMO_PASSWORD}"`);
  } finally {
    await admin.end();
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const st = await startDevStack({ seed: !process.env.BENCH_NO_SEED });
  console.log(`portico ${st.urls.portico}  credence ${st.urls.credence}  echo ${st.urls.echo}`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, () => void st.close().finally(() => process.exit(0)));
}
