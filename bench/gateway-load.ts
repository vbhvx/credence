/**
 * Gateway load test. Starts the real stack (Credence, echo upstream, Portico) in a child process on
 * its own database, then drives it from this process with undici over keep-alive connections.
 *
 *   eval "$(bash scripts/pg-local.sh start)"; npm run bench
 *
 * Scenarios (each SECONDS long):
 *   upstream-direct   echo upstream only, signed headers built by the client: the floor
 *   gateway-key-cN    Portico + API key (lookup, constant-time compare, bucket, quotas, proxy), N connections
 *   gateway-16keys-c64 the same with load spread over 16 keys (no single hot bucket/quota row)
 *   gateway-jwt-c64   Portico + JWT (ES256 verify, session check, role check, bucket, quota, proxy)
 *   rate-correctness  one key, burst 100 at 200/s, 64 connections: admitted vs the bound burst + rate·t
 *   quota-exact       one key with a daily quota of 3000, 64 connections: admitted must be exactly 3000
 * Results: bench/results/gateway-load.json and .md. Numbers are for this machine only.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { Agent, request } from "undici";
import { sign } from "../src/shared/gateway-signature.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SECONDS = Number(process.env.BENCH_SECONDS ?? 10);
const HOST = process.env.CREDENCE_PGHOST ?? "/tmp";
const PORT = process.env.CREDENCE_PGPORT ?? "55502";
const DB = "credence_bench";
const P = { portico: 8500, credence: 8501, echo: 8502 };
const G = `http://127.0.0.1:${P.portico}`;

function pct(sorted: number[], p: number) {
  return sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))]! : 0;
}

async function run(name: string, conns: number, make: () => { url: string; headers: Record<string, string> }, seconds = SECONDS) {
  const agent = new Agent({ connections: conns, pipelining: 1, keepAliveTimeout: 30_000 });
  const lat: number[] = [];
  const codes: Record<number, number> = {};
  const end = Date.now() + seconds * 1000;
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: conns }, async () => {
      while (Date.now() < end) {
        const { url, headers } = make();
        const s = performance.now();
        const r = await request(url, { headers, dispatcher: agent });
        await r.body.dump();
        lat.push(performance.now() - s);
        codes[r.statusCode] = (codes[r.statusCode] ?? 0) + 1;
      }
    }),
  );
  const elapsed = (performance.now() - t0) / 1000;
  await agent.close();
  lat.sort((a, b) => a - b);
  const out = {
    scenario: name,
    connections: conns,
    seconds: +elapsed.toFixed(2),
    requests: lat.length,
    rps: Math.round(lat.length / elapsed),
    p50ms: +pct(lat, 50).toFixed(2),
    p95ms: +pct(lat, 95).toFixed(2),
    p99ms: +pct(lat, 99).toFixed(2),
    maxms: +(lat.at(-1) ?? 0).toFixed(2),
    status: codes,
  };
  console.log(JSON.stringify(out));
  return out;
}

async function json(method: string, p: string, body?: unknown, token?: string) {
  const r = await fetch(G + p, { method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return r.json() as Promise<any>; // eslint-disable-line @typescript-eslint/no-explicit-any
}

async function main() {
  // fresh database
  const admin = new pg.Client({ connectionString: `postgres://postgres@/postgres?host=${encodeURIComponent(HOST)}&port=${PORT}` });
  await admin.connect();
  await admin.query(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
  await admin.end();

  const child = spawn(process.execPath, ["--import", "tsx", "scripts/dev.ts"], {
    cwd: root,
    env: { ...process.env, CREDENCE_DB: DB, PORTICO_PORT: String(P.portico), CREDENCE_PORT: String(P.credence), ECHO_PORT: String(P.echo), LOG_LEVEL: "warn", BENCH_NO_SEED: "1", JWT_USER_RATE_PER_SEC: "100000", JWT_USER_BURST: "1000000" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise<void>((resolve, reject) => {
    child.stdout.on("data", (d: Buffer) => (d.toString().includes("portico http") ? resolve() : undefined));
    child.on("exit", (c) => reject(new Error(`stack exited ${c}`)));
  });
  const secret = JSON.parse(fs.readFileSync(path.join(root, ".dev-secrets.json"), "utf8")).gateway as string;
  const dbAdmin = new pg.Pool({ connectionString: `postgres://postgres@/${DB}?host=${encodeURIComponent(HOST)}&port=${PORT}` });

  try {
    const su = await json("POST", "/v1/auth/signup", { email: "bench@bench.example", password: "bench password 2026", name: "Bench" });
    await dbAdmin.query(`UPDATE credence.orgs SET plan = 'enterprise' WHERE id = $1`, [su.orgId]);
    const mk = async (body: Record<string, unknown>) => (await json("POST", `/v1/orgs/${su.orgId}/keys`, { name: "bench", scopes: ["echo:read"], ...body }, su.accessToken)).key as string;
    const fast = await mk({ ratePerSec: 10_000, burst: 100_000 });

    const results = [];
    const echoPath = "/bench";
    results.push(
      await run("upstream-direct", 64, () => {
        const h: Record<string, string> = { "x-request-id": "bench-direct-0001", "x-portico-ts": String(Math.floor(Date.now() / 1000)), "x-portico-route": "echo", "x-portico-auth": "api_key", "x-portico-org": su.orgId, "x-portico-subject": "key:bench", "x-portico-key-id": "", "x-portico-scopes": "echo:read", "x-portico-role": "", "x-portico-client-ip": "127.0.0.1" };
        h["x-portico-signature"] = sign(secret, "GET", echoPath, h);
        return { url: `http://127.0.0.1:${P.echo}${echoPath}`, headers: h };
      }),
    );
    for (const c of [1, 16, 64]) results.push(await run(`gateway-key-c${c}`, c, () => ({ url: `${G}/api/echo${echoPath}`, headers: { "x-api-key": fast } })));
    // Same load spread over 16 keys: separates per-key row-lock serialisation from gateway overhead.
    const many = await Promise.all(Array.from({ length: 16 }, () => mk({ ratePerSec: 10_000, burst: 100_000 })));
    let i = 0;
    results.push(await run("gateway-16keys-c64", 64, () => ({ url: `${G}/api/echo${echoPath}`, headers: { "x-api-key": many[i++ % 16]! } })));
    results.push(await run("gateway-jwt-c64", 64, () => ({ url: `${G}/api/echo${echoPath}`, headers: { authorization: `Bearer ${su.accessToken}` } })));
    // (the access token lives 5 minutes; the whole bench runs well inside that)

    const limited = await mk({ ratePerSec: 200, burst: 100 });
    const rate = await run("rate-correctness", 64, () => ({ url: `${G}/api/echo${echoPath}`, headers: { "x-api-key": limited } }));
    const admitted = rate.status[200] ?? 0;
    const bound = 100 + Math.ceil(200 * rate.seconds);
    const rateCheck = { admitted, bound, holds: admitted <= bound, utilisation: +(admitted / bound).toFixed(3) };
    console.log(JSON.stringify({ rateCheck }));

    const quotaKey = await mk({ ratePerSec: 10_000, burst: 100_000, dailyQuota: 3000 });
    const quota = await run("quota-exact", 64, () => ({ url: `${G}/api/echo${echoPath}`, headers: { "x-api-key": quotaKey } }), 4);
    const quotaCheck = { admitted: quota.status[200] ?? 0, limit: 3000, holds: (quota.status[200] ?? 0) === 3000 };
    console.log(JSON.stringify({ quotaCheck }));

    const pgv = (await dbAdmin.query("SHOW server_version")).rows[0].server_version;
    const report = {
      date: new Date().toISOString(),
      machine: { cpu: os.cpus()[0]?.model, cores: os.cpus().length, memGiB: Math.round(os.totalmem() / 2 ** 30), os: `${os.type()} ${os.release()}`, node: process.version, postgres: pgv },
      setup: "All processes on one machine: load client (this process), one Node process running Credence + echo + Portico, Postgres 16 on a unix socket. Portico pool 40 connections. Keep-alive HTTP/1.1, no TLS.",
      results: [...results, rate, quota],
      rateCheck,
      quotaCheck,
    };
    fs.mkdirSync(path.join(root, "bench/results"), { recursive: true });
    fs.writeFileSync(path.join(root, "bench/results/gateway-load.json"), JSON.stringify(report, null, 2) + "\n");
    const rows = report.results.map((r) => `| ${r.scenario} | ${r.connections} | ${r.requests} | ${r.rps} | ${r.p50ms} | ${r.p95ms} | ${r.p99ms} | ${Object.entries(r.status).map(([k, v]) => `${k}: ${v}`).join(", ")} |`);
    const md = [
      `# Gateway load test`,
      ``,
      `Run ${report.date}. ${report.machine.cpu}, ${report.machine.cores} cores, ${report.machine.memGiB} GiB, ${report.machine.os}, Node ${report.machine.node}, Postgres ${pgv}.`,
      ``,
      report.setup,
      ``,
      `| Scenario | Conns | Requests | Req/s | p50 ms | p95 ms | p99 ms | Status codes |`,
      `|---|---|---|---|---|---|---|---|`,
      ...rows,
      ``,
      `Rate limit under load (burst 100, 200/s, 64 connections): admitted ${rateCheck.admitted}, bound ${rateCheck.bound} (burst + rate x ${rate.seconds}s), holds: ${rateCheck.holds}.`,
      ``,
      `Quota under load (daily quota 3000, 64 connections): admitted ${quotaCheck.admitted}, holds: ${quotaCheck.holds}.`,
      ``,
    ].join("\n");
    fs.writeFileSync(path.join(root, "bench/results/gateway-load.md"), md);
    console.log("\n" + md);
  } finally {
    await dbAdmin.end();
    child.kill("SIGTERM");
  }
}

await main();
