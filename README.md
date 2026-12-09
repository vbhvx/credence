# Credence + Portico: identity and edge (P6)

![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791)
![Tests](https://img.shields.io/badge/tests-106%20on%20real%20Postgres-2456d6)
![Status](https://img.shields.io/badge/status-portfolio%20project-5a5850)

> **Portfolio project.** Demo data only, never deployed. Read [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) before you cite anything: it says what is verified and what is not.

This repo is two services on one Postgres:

- **Credence**, an identity service. It provides:
  - sign-up and login with Argon2id;
  - server-side sessions;
  - five-minute ES256 access tokens;
  - rotating refresh tokens with reuse detection (a replayed token revokes the whole session);
  - roles scoped to organizations;
  - hashed, scoped API keys;
  - a hash-chained, append-only audit log;
  - JWKS key rotation;
  - a console.
- **Portico**, an API gateway. It:
  - routes requests by a versioned config file;
  - authenticates by JWT or API key;
  - enforces per-key rate limits and daily quotas as atomic Postgres operations;
  - strips spoofable identity headers and signs its own;
  - carries one request id from the edge to the upstream and into the audit log.

The question the repo answers: **what stops a stolen token, a forged header, a forgotten `WHERE` or 200 parallel clients from getting through?** Each answer is a test that runs against a real Postgres, connected as the real non-superuser roles.

This is programme **P6** from `Project_Idea_List.md`:

| Module | Here |
|---|---|
| 10 Credence (identity) | `src/credence/`, `web/` (console) |
| 12 Latch (hardened auth) | Read and reused (Argon2id parameters, `SET LOCAL` tenant context, opaque hashed tokens). Not modified. Its gaps fixed here: [SECURITY_REVIEW §6](docs/SECURITY_REVIEW.md#6-lessons-applied-from-12_latch-and-7_fellow) |
| 14 Portico (gateway) | `src/portico/`, `config/portico.routes.json` |
| 6 Enclave (tenant layer, inside 7_Fellow) | Five-role model, rank-capped grants and plan quotas taken from Fellow's `permissions.ts` and `plans.ts`. Not modified. |

Engineering blueprint (stages 1 to 9 were written before any code): [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md). Structure record: [`docs/STRUCTURE.md`](docs/STRUCTURE.md).

![Console: audit log with chain verification](docs/screenshots/console-06-audit.png)

## Invariants → tests

| Invariant | What must always hold | Proven by |
|---|---|---|
| INV-1 | Only Argon2id hashes are stored (a DB CHECK refuses anything else) | `tests/auth.test.ts` |
| INV-2 | A refresh token is exchanged at most once, even when 20 requests race with it | `tests/refresh-rotation.test.ts` (20-parallel race + fast-check model) |
| INV-3 | Reusing a spent refresh token revokes its session and every token in the family | `tests/refresh-rotation.test.ts` |
| INV-4 | Revoked or expired sessions and keys, and removed members, fail on the very next request at Credence and Portico | `tests/revocation.test.ts` (incl. revoke while 50 requests are in flight) |
| INV-5 | `alg:none`, HS256 signed with the public key, RS256, a foreign key, wrong `aud`/`iss`/`typ`, expired, not-yet-valid, unknown kid and bit-flipped tokens are all rejected | `tests/jwt.test.ts` (incl. fast-check mutation) |
| INV-6 | Secrets are stored only hashed or encrypted; comparisons run in constant time over 32-byte digests; unknown emails cost one Argon2id verify | `tests/timing.test.ts`, `tests/jwks.test.ts` |
| INV-7 | Nobody grants above their own rank; an org always keeps an owner, even when two owners race | `tests/rbac.test.ts` |
| INV-8 | Tenant isolation as **login** role `credence_app` / `portico_app` (NOSUPERUSER NOBYPASSRLS): no cross-tenant reads or writes; no bypass switch; the definer functions are an exact, asserted list | `tests/rls.test.ts` |
| INV-9 | The audit log is append-only (no grant, plus a trigger); any edit, deletion or truncation is found at its sequence number | `tests/audit.test.ts` |
| INV-10 | Rate limit: admitted ≤ burst + rate·t for one key, across two gateway replicas | `tests/limits.test.ts`, load test |
| INV-11 | Quota: exactly min(N, limit) admitted; key and org counters increment together or not at all | `tests/limits.test.ts`, load test |
| INV-12 | Clients cannot set internal identity headers; upstreams accept identity only with a fresh HMAC | `tests/gateway.test.ts` |
| INV-13 | One request id across the response, the upstream, the access log and the Credence audit row | `tests/gateway.test.ts` |
| INV-14 | Key rotation: one active key; old tokens keep working until the key is retired, and fail after | `tests/jwks.test.ts` |

## Results

| Check | Result |
|---|---|
| `npm test` | **106 passed, 11 files**, about 15 s, against Postgres 16 as the real roles |
| `npm run typecheck` | server and console: 0 errors |
| `npm run build` | `tsc` + `vite build`: OK |
| `npm audit` | 0 vulnerabilities |
| Load test | See below |

### Load test (measured, one laptop)

`npm run bench`. Apple M5 (10 cores), Node 26, Postgres 16 on a unix socket. Everything runs on one machine: the load client, one Node process running Credence + echo + Portico, and Postgres. Keep-alive HTTP, no TLS. Each scenario runs for 10 s. Full table: [`bench/results/gateway-load.md`](bench/results/gateway-load.md).

| Scenario | Conns | Req/s | p50 ms | p99 ms |
|---|---|---|---|---|
| Upstream direct (floor, no gateway) | 64 | 63,432 | 0.82 | 2.77 |
| Gateway + API key | 1 | 2,555 | 0.34 | 1.35 |
| Gateway + API key | 16 | 6,462 | 2.06 | 7.33 |
| Gateway + API key | 64 | 5,239 | 10.66 | 32.85 |
| Gateway + API key, load over 16 keys | 64 | 5,704 | 10.15 | 29.28 |
| Gateway + JWT (ES256 verify, session and role check) | 64 | 5,672 | 10.72 | 21.54 |

The limits held under that load:

- **Rate limit** (burst 100, 200/s, 64 connections for 10 s): **2,096 admitted** against a bound of 2,100. 141,898 requests were refused.
- **Quota** (3,000 a day): **exactly 3,000 admitted** out of 36,694.

**What it shows.** A gateway check (key lookup, constant-time compare, bucket, quotas, proxy) adds about 0.3 ms at one connection. Throughput levels off around 5 to 6.5k req/s at 16 or more connections.

**What it does not show.** Why it levels off. Spreading the load over 16 keys barely helps. That points at either the single Node process (gateway, Credence and the upstream share one event loop here) or the one org-quota row that every request of an org locks. I did not profile to separate the two. No multi-machine or TLS numbers exist.

## Quick start

Requirements: Node ≥ 20.11 (tested on 26) and Postgres 16 binaries (`initdb`, `pg_ctl`).

```bash
npm install
eval "$(bash scripts/pg-local.sh start)"   # throwaway Postgres on a unix socket, port 55502
npm run build                              # server (tsc) + console (vite)
npm run dev                                # bootstrap roles, migrate, seed demo data, start all three
open http://127.0.0.1:8400/                # landing, through the gateway
open http://127.0.0.1:8400/console         # ines@tallowmere.example / "demo password 2026"
npm test                                   # 106 tests (uses database credence_test)
npm run bench                              # load test (uses database credence_bench)
bash scripts/pg-local.sh stop
```

### First API call

```bash
G=http://127.0.0.1:8400
T=$(curl -s $G/v1/auth/signup -H 'content-type: application/json' \
  -d '{"email":"you@demo.example","password":"twelve chars plus","name":"You"}')
ACCESS=$(echo $T | jq -r .accessToken); ORG=$(echo $T | jq -r .orgId)
KEY=$(curl -s $G/v1/orgs/$ORG/keys -H "authorization: Bearer $ACCESS" -H 'content-type: application/json' \
  -d '{"name":"first","scopes":["echo:read"],"ratePerSec":5,"burst":10,"dailyQuota":1000}' | jq -r .key)
curl -s $G/api/echo/hello -H "x-api-key: $KEY" -H 'x-request-id: my-trace-0001' | jq .identity
#  -> the identity the upstream received: org, key:<id>, scopes, signed by Portico
curl -s -X DELETE $G/v1/orgs/$ORG/keys/<id> -H "authorization: Bearer $ACCESS"   # revoke: next call is 401
```

## Architecture

```
client ──► Portico :8400 ── request id → strip x-portico-*/x-forwarded-* → route (longest prefix)
             │                → JWT (JWKS, aud=portico) or API key (prefix + SHA-256, constant time)
             │                → session/key live? role fresh? (definer functions, no cache)
             │                → token bucket (1 atomic UPSERT) → quotas (row locks, both or neither)
             │                → HMAC-signed identity headers → upstream → access log (batched)
             ├──► Credence :8401   /v1/* API, /console, /, /.well-known/jwks.json
             └──► echo :8402       demo upstream; refuses anything without a fresh gateway signature
Postgres 16
  credence_owner   owns the tables, runs migrations
  credence_app     NOSUPERUSER NOBYPASSRLS; RLS on every tenant table
  portico_app      NOSUPERUSER NOBYPASSRLS; no credence.* tables, 5 definer functions
```

### API (Credence, `/v1`)

| Group | Endpoints |
|---|---|
| Auth | `POST auth/signup`, `auth/login`, `auth/refresh` (body, or cookie + `x-csrf: 1`), `auth/logout`, `auth/logout-all`, `auth/switch-org` |
| Me | `GET me`, `GET me/audit` |
| Sessions | `GET sessions`, `DELETE sessions/:id` |
| Orgs | `GET orgs`, `POST orgs`, `GET orgs/:org`, `GET orgs/:org/usage` |
| Members | `GET orgs/:org/members`, `POST orgs/:org/members`, `PATCH orgs/:org/members/:user`, `DELETE orgs/:org/members/:user` |
| API keys | `GET orgs/:org/keys`, `POST orgs/:org/keys` (plaintext returned once), `DELETE orgs/:org/keys/:id` |
| Audit | `GET orgs/:org/audit`, `GET orgs/:org/audit/verify`, `GET orgs/:org/audit/head` |
| Admin | `GET admin/signing-keys`, `POST admin/signing-keys/rotate`, `POST admin/signing-keys/:kid/retire` |
| Public | `GET /.well-known/jwks.json`, `GET /healthz` |

- **Errors:** always `{ "error": { "code", "message", "requestId" } }`. Cross-tenant requests get 404, not 403. Every auth failure is the same 401.
- **Gateway headers:** responses carry `x-request-id`, `ratelimit-limit`, `ratelimit-remaining` and `x-quota-remaining`. A 429 adds `retry-after`.

### For the Mini Payments Rail (blueprint 05)

That capstone sits behind Portico and uses Credence keys. To connect it:

1. Add a route such as `{ "id": "payments", "prefix": "/api/payments", "upstream": "${PAYMENTS_URL}", "auth": "api_key", "scopes": ["payments:write"] }`.
2. Verify `x-portico-signature` in the payments service with `verify()` from `src/shared/gateway-signature.ts`.
3. Take the merchant from `x-portico-org` and the key from `x-portico-key-id`.

Its FR-5 and INV-8 (keys hashed, scoped, immediately revocable; limits under concurrency) and NFR-2 (request id end to end) are INV-4, INV-6, INV-10, INV-11 and INV-13 here.

## Stack and why

| Choice | Why |
|---|---|
| TypeScript (strict, `noUncheckedIndexedAccess`), Fastify 5, zod 4 | Same as `12_Latch` and `49_Counterpoint`. zod schemas are `.strict()`, so unknown fields such as `isPlatformAdmin` are rejected. |
| Raw parameterized SQL on `pg`, no ORM | The security properties live in SQL: RLS policies, the `SECURITY DEFINER` boundary, the conditional `UPDATE … WHERE used_at IS NULL` that arbitrates refresh races, the single-statement token bucket and the row-locked quota function. An ORM would hide exactly the lines under review. |
| Argon2id (`argon2`, 64 MiB, t=3, p=1) | Memory-hard and has no 72-byte truncation. The idea list §3 flags a bcrypt-vs-Argon2id inconsistency for Latch: Latch's code is Argon2id, and this repo is Argon2id throughout, enforced by a DB CHECK. |
| `jose` for JWT and JWKS | Hand-rolled JWT verification is where alg-confusion bugs live. Credence pins `ES256`, checks the header first and tests the classic attacks against it. |
| ES256, not HS256 | Verifiers hold only public keys; Portico cannot mint tokens. |
| JWT **plus** a live session check | Pure stateless JWTs cannot be revoked before they expire. The check costs one indexed lookup per request, which is included in the load numbers. |
| Rate limits and quotas in Postgres, not in-process | They stay correct with any number of gateway replicas (tested with two). This cost is not hidden: the 16-key run shows where throughput levels off. |
| vitest + fast-check, real Postgres | Concurrency and RLS bugs do not show up against mocks. Property tests cover refresh sequences, JWT mutation, RBAC ranks and bucket bounds. |
| Vite + React console | Same as Counterpoint's web app. The access token lives in memory only; the refresh token is an HttpOnly cookie. |

## Repository layout

```
db/bootstrap.sql            roles and schemas (superuser, once)
db/migrations/              001_schema.sql, 002_security.sql (grants, RLS, audit chain, definer functions, admit)
src/shared/                 crypto, tenant-context transactions, request id, gateway signature, errors, plans
src/credence/               app, routes, sessions/refresh, signing keys, tokens, RBAC, audit verifier
src/portico/                app (pipeline + proxy), auth, limiter, access log, route config
src/upstream/echo.ts        reference upstream that verifies the gateway signature
web/                        console (Vite + React)
public/landing/             landing page (design-taste-frontend kit)
config/portico.routes.json  route table
tests/                      11 files, 106 tests
bench/                      load test + results
docs/                       BLUEPRINT, STRUCTURE, SECURITY_REVIEW, screenshots
```

## Known limits

All of these are listed in detail in [SECURITY_REVIEW §3](docs/SECURITY_REVIEW.md#3-checklist-verified-vs-not).

- **Missing account flows.** There is no MFA, email verification or password reset, and no self-service account deletion.
- **Signup can enumerate accounts**: it returns 409 for an existing email.
- **No transport security.** It runs on local http; there is no TLS and no mTLS between gateway and upstreams.
- **Gateway signature gaps.** The signature does not cover the body, and the secret is shared by every upstream.
- **No cap on concurrent Argon2 hashes**, so a burst of logins can exhaust memory.
- **Key-retirement delays.**
  - A force-retired signing key keeps verifying at Portico for up to the JWKS cache age (60 s by default).
  - Multi-replica Credence caches keys for 30 s.
- **Strict refresh reuse detection**: two browser tabs refreshing at the same instant log the user out. This is by design.
- **Audit tail truncation** by a DB owner is detected only against a head recorded outside the database, and nothing publishes that head automatically.
- **Untested operating conditions.** It runs as a single process with no CI and no container images. The load numbers come from one laptop.
- **What next:**
  - a hashing semaphore;
  - body signing and mTLS to upstreams;
  - a Redis-free sharded quota counter to remove the per-org hot row;
  - TOTP;
  - email flows once an email service is allowed.

## License

MIT.
