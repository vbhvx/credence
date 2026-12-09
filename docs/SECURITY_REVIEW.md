# Security review: Credence + Portico (P6)

The programme guardrail is **security review before public claims**. This document is that review. It lists what is defended, how it is checked, and what is **not** verified.

Read the "Not verified" column before citing anything.

- **Scope:** this repository at the commit that adds this file. Credence (identity API and console), Portico (gateway), the echo upstream, the SQL in `db/`, and the local dev stack.
- **Reviewer:** the author. The review was written from the code and the tests. There has been no external review, no penetration test and no fuzzing campaign.
- **Status:** portfolio project, local only, never deployed. Demo data only.

---

## 1. System and trust boundaries

```
Internet ──(1)──► Portico :8400 ──(3)──► upstreams (echo, Credence, future payments rail)
                     │  (2) JWKS over HTTP (Credence)
                     │  (4) SQL as portico_app: definer functions + portico.* only
                     ▼
                 Postgres 16 ◄──(5) SQL as credence_app (RLS) ── Credence :8401
                     ▲
                     └── credence_owner: migrations only;  postgres superuser: bootstrap only
```

| # | Boundary | What crosses it | Trust rule |
|---|---|---|---|
| 1 | Client → Portico | Any header, path or body | Nothing from the client is trusted. Internal headers are stripped. The request id is validated. |
| 2 | Portico → Credence JWKS | Public keys | HTTP on localhost here; HTTPS is needed in any real deployment (not done). |
| 3 | Portico → upstream | Signed identity headers | The upstream accepts identity only with a valid HMAC that is under 60 s old. |
| 4 | Portico → Postgres | API-key lookup, session status, member role, quota admit | `portico_app` cannot read any `credence.*` table; it may only call five definer functions (plus the two context helpers). |
| 5 | Credence → Postgres | Every tenant query | `credence_app` is NOSUPERUSER NOBYPASSRLS and not an owner. RLS applies to every tenant table. |

**Assets, most valuable first:**

1. Signing private keys (whoever holds them can mint any access token).
2. The gateway HMAC secret (whoever holds it can forge identity to upstreams).
3. API-key secrets and refresh tokens.
4. Password hashes.
5. Tenant data (members, keys, usage).
6. The audit log's integrity.

---

## 2. Threat model (STRIDE, per component)

| Threat | Where | Defence | Verified by |
|---|---|---|---|
| **S** Credential stuffing / brute force | `POST /v1/auth/login` | Argon2id (64 MiB, t=3); a Postgres fixed-window throttle per IP (30/min) and per account (10/15 min) | `auth.test.ts` "login throttle" |
| **S** Account enumeration by message or timing | login | Identical 401 body; a dummy Argon2id verify for unknown emails | `auth.test.ts`, `timing.test.ts` (spy + median-latency ratio) |
| **S** Stolen refresh token replayed | `POST /v1/auth/refresh` | Single-use tokens; any reuse revokes the whole session (family) | `refresh-rotation.test.ts` (incl. 20-parallel race and a fast-check model) |
| **S** Forged JWT: alg confusion | Credence + Portico | `jose` with `algorithms: ['ES256']`, a header pre-check, `typ: at+jwt`, required claims | `jwt.test.ts`: `alg:none`, HS256 with the public key (SPKI and JWK) as secret, RS256, a foreign EC key under the real kid |
| **S** Token replayed to another service | Portico | `aud` must be `portico` at the gateway and `credence` at Credence | `jwt.test.ts` "wrong audience" |
| **S** Forged identity headers to an upstream | Portico → upstream | Edge strips `x-portico-*`, `x-credence-*`, `x-forwarded-*`, `forwarded`, `x-real-ip` and inbound `x-request-id`. The upstream verifies an HMAC over method, path and every identity header. | `gateway.test.ts` "header spoofing" (5 tests) |
| **S** Spoofed client IP to dodge throttling | Credence | Client IP is taken only from a *signed* gateway header, else the socket address | `gateway.test.ts` "Credence trusts a forwarded client IP only when Portico signed it" |
| **T** Audit rows edited or deleted | `credence.audit_log` | The app role has no write grant; appends only via the definer `audit_append`; a trigger blocks UPDATE, DELETE and TRUNCATE even for the owner; a SHA-256 hash chain | `audit.test.ts` (10 tests: edit, actor, timestamp, re-hashed edit, middle delete, tail truncation, 50 concurrent appends) |
| **T** Quota or rate counters bypassed by concurrency | Portico | One atomic UPSERT token bucket; quota rows locked and incremented both-or-neither | `limits.test.ts` (200 parallel, two replicas, fast-check) and the load test |
| **R** "I didn't revoke that key" | Audit | Each mutation writes an audit row with actor, IP and request id in the same transaction as the change | `audit.test.ts`, `gateway.test.ts` "same id lands in the Credence audit row" |
| **I** Cross-tenant read through a forgotten `WHERE` | Every tenant table | Postgres RLS with transaction-scoped context. No bypass GUC (Latch's `app.bypass_rls` gap is closed). | `rls.test.ts` (13 tests, logged in **as** `credence_app` / `portico_app`, not `SET ROLE`) |
| **I** Secrets readable from a DB dump | DB | API keys and refresh tokens stored as SHA-256 only; signing keys AES-256-GCM under `CREDENCE_KEK`; a DB CHECK refuses a public JWK containing `d` and any non-Argon2id password hash | `auth.test.ts`, `jwks.test.ts` |
| **I** Timing leak on key compare | Portico | Both sides HMAC'd to 32 bytes, then `crypto.timingSafeEqual`; an unknown prefix still compares against a dummy digest | `timing.test.ts` (spy on `timingSafeEqual`, source check) |
| **I** Secrets in logs | All | pino redacts `authorization`, `cookie`, `x-api-key`, `set-cookie`, `*.password`, `*.refreshToken`; the plaintext key appears only in the create response | Code review only (see §3) |
| **D** Request floods per key or user | Portico | Token bucket per key (and per user+org for JWT); daily quotas per key and per org plan | `limits.test.ts`, load test |
| **D** Postgres down | Portico | Fail closed: 503, nothing admitted | `gateway.test.ts` "drill: with Postgres unreachable" |
| **D** Slow or dead upstream | Portico | Per-route timeout → 504; connection error → 502 | `gateway.test.ts` |
| **E** Admin grants owner / demotes owner / last owner leaves | Members API | Rank rule; the actor's role is re-read under row locks (a TOCTOU found and fixed during this review); last-owner guard | `rbac.test.ts` (incl. concurrent mutual demotion) |
| **E** Demoted or removed member keeps access | Portico | Org role is read fresh on every JWT request, not taken from the token | `revocation.test.ts` "membership removal takes effect at the gateway" |
| **E** Revoked key or session still works | Both | No cache: a key row and session row are read on every request | `revocation.test.ts` (8 tests incl. revoke-under-load) |
| **E** Path tricks to reach an authenticated route via `/` (auth none) | Portico | Routing on the WHATWG-normalised path; `..`, `%2e%2e` and `./` are resolved first | `gateway.test.ts` "dot segments are resolved before routing" |
| **E** Signing-key compromise | Credence | Rotate, then force-retire; retired kids are dropped from JWKS | `jwks.test.ts` |

---

## 3. Checklist (verified vs not)

`✔` = an automated test in this repo asserts it. `◐` = partly verified (the note says which part). `✘` = not verified.

| Control | Status | Evidence or gap |
|---|---|---|
| Argon2id only, never bcrypt (resolves the idea list's §3 Latch inconsistency here; Latch's own code also uses Argon2id) | ✔ | DB CHECK `password_hash LIKE '$argon2id$%'`; `auth.test.ts` |
| Refresh rotation, single use, family revocation on reuse | ✔ | `refresh-rotation.test.ts` |
| Immediate session and key revocation | ✔ | `revocation.test.ts` |
| JWT alg pinning, aud, iss, exp, nbf, typ, kid | ✔ | `jwt.test.ts` |
| JWKS rotation with overlap and retire | ✔ | `jwks.test.ts` |
| Constant-time secret comparison | ◐ | The mechanism is asserted (spy, fixed 32-byte inputs, no early exit). No statistical timing attack was mounted against the API-key path. |
| No account enumeration on login | ✔ | `timing.test.ts`, `auth.test.ts` |
| No account enumeration on **signup** | ✘ | Signup returns 409 for an existing email. Without email delivery there is no enumeration-safe flow. Mitigated only by the per-IP signup throttle (10/hour). |
| RLS as a real non-superuser login role | ✔ | `rls.test.ts` |
| Complete list of cross-tenant paths | ✔ | `rls.test.ts` asserts the exact set of `SECURITY DEFINER` functions and the exact set of non-RLS tables |
| RLS protects against SQL injection | ✘ | **It does not.** An injected `set_config('app.org_id', …)` would switch tenant. The defence against SQLi is parameterized SQL everywhere (code review; there is no fuzz test). RLS is a backstop for *forgotten filters*, not for injection. |
| Audit log append-only and tamper-evident | ✔ | `audit.test.ts` |
| Audit tail truncation by a DB owner | ◐ | Detected only against a head recorded **outside** the DB (`GET …/audit/head`). Nothing publishes that head automatically. |
| Rate limit and quota exact under concurrency | ✔ | `limits.test.ts`; load test: 2,096 admitted against a bound of 2,100; quota exactly 3,000 of 3,000 |
| Header spoofing at the edge | ✔ | `gateway.test.ts` |
| Upstream authenticity (HMAC) | ◐ | Verified for headers, method, path and time. **The body is not signed.** The secret is shared and symmetric, so any upstream holding it can forge identity to the others. Replay inside the 60 s window is possible for anyone on the internal network. mTLS is not done. |
| Request id end to end | ✔ | `gateway.test.ts` (response, upstream, access log, Credence audit row) |
| CSRF on cookie refresh | ✔ | `SameSite=Strict`, `Path=/v1/auth`, plus a required `x-csrf: 1` header; `auth.test.ts` "browser mode" |
| CORS closed | ✔ | `gateway.test.ts` "no CORS" |
| Security headers (CSP without `unsafe-inline` scripts, nosniff, DENY, no-store) | ✔ | `gateway.test.ts` "Credence sends a strict CSP" |
| Fail closed when Postgres is down | ✔ | `gateway.test.ts` drill |
| Secrets not in logs | ◐ | The redaction config is in `src/shared/logger.ts`. No test captures log output and searches it for secrets. |
| TLS / HSTS | ✘ | Local http only. `COOKIE_SECURE=true` is enforced when `NODE_ENV=production`; there is no TLS termination. |
| MFA, email verification, password reset | ✘ | Not built (see STRUCTURE.md). |
| Argon2 memory exhaustion (64 MiB per concurrent login) | ✘ | No cap on concurrent hashes. 100 parallel logins ask for about 6.4 GB. A semaphore around hashing is next work. |
| Forced key retire takes effect at Portico at once | ◐ | Credence rejects at once (same process). Portico keeps a JWKS cache (`jwksCacheMaxAgeMs`, default 60 s, plus a 2 s refetch cooldown). A *forced* retire after a compromise can leave a window of up to about 60 s at the gateway. The test uses a 50 ms cache. |
| Multi-replica Credence key cache | ✘ | Each Credence replica caches signing keys for 30 s. A retire on one replica is not seen by another for up to 30 s. Untested (single process only). |
| KEK management | ✘ | `CREDENCE_KEK` comes from the environment. There is no KMS and no KEK rotation. |
| Dependency audit | ✔ (at review time) | `npm audit`: 0 vulnerabilities (prod and dev) on 2026-12-09. Not wired into CI (there is no CI here). |
| HTTP request smuggling / proxy desync | ✘ | Relies on Node's HTTP parser and on `fetch` (undici) upstream. Not tested. |
| Access-log completeness | ◐ | Rows are batched every 250 ms, so a crash loses at most one batch. Unauthenticated requests have no org, so tenants never see them in the console (they are in stdout JSON logs). |

---

## 4. Invariant → test traceability

| Invariant (BLUEPRINT §3) | Tests |
|---|---|
| INV-1 Argon2id only | `auth.test.ts`: "stores only an Argon2id hash", "the database itself refuses a non-Argon2id hash" |
| INV-2 Refresh single use | `refresh-rotation.test.ts`: "20 concurrent refreshes…", "property: … matches the model" |
| INV-3 Reuse kills the family | `refresh-rotation.test.ts`: "reusing a spent token revokes the family…", "reuse in one session does not touch the user's other sessions" |
| INV-4 Immediate revocation | `revocation.test.ts` (all 8), `auth.test.ts` "logout…" |
| INV-5 Token validity | `jwt.test.ts` (all 9), `jwks.test.ts` |
| INV-6 Secrets at rest and constant time | `timing.test.ts`, `jwks.test.ts` "private keys are stored only encrypted", `auth.test.ts` |
| INV-7 RBAC | `rbac.test.ts` (all 10), `revocation.test.ts` "membership removal…" |
| INV-8 Tenant isolation | `rls.test.ts` (all 13), `rbac.test.ts` "non-members get 404" |
| INV-9 Audit integrity | `audit.test.ts` (all 10) |
| INV-10 Rate limit bound | `limits.test.ts` "200 parallel…", "two gateway replicas…", "property…"; `bench/results/gateway-load.md` |
| INV-11 Quota exactness | `limits.test.ts` "quota of 37", "org quota across two keys", "rate-limited requests do not consume quota"; load test "quota-exact" |
| INV-12 Header integrity | `gateway.test.ts` "header spoofing" block |
| INV-13 Traceability | `gateway.test.ts` "request id" block |
| INV-14 Key rotation | `jwks.test.ts` |

---

## 5. Findings during the review (fixed)

1. **TOCTOU in member changes.** The actor's role was read before the row locks were taken, so a just-demoted owner could still act as owner. The role is now re-read under the lock (`src/credence/routes/orgs.ts`), and `rbac.test.ts` races two owners against each other.
2. **Wrong-KEK start-up.** A mismatched `CREDENCE_KEK` used to surface as 500s on the first token issue. Credence now refuses to start.
3. **Integer cast of fractional rates.** `COALESCE($9, 10)` inferred an integer type and rejected a rate of `0.5/s` with a 500. The parameters are now cast explicitly.
4. **Console refresh race.** Strict reuse detection plus React StrictMode (or two parallel 401s) would revoke the user's own session. The console's refresh is now single-flight. Two *tabs* racing can still log the user out; that is the documented cost of strict reuse detection.

## 6. Lessons applied from 12_Latch and 7_Fellow

- Latch's RLS policies honour `current_setting('app.bypass_rls') = 'on'`. Any role can set a custom GUC, so this is a one-statement RLS bypass. Here there is no such switch (tested).
- Latch's RLS test uses `SET LOCAL ROLE latch_app` from a superuser connection. Here the tests log in as the runtime roles.
- Latch limits rates in memory per instance; Fellow uses a Postgres fixed window that keeps incrementing past the limit. Here the token bucket stops at zero and the quota counter never exceeds its limit.
- Fellow's `clientIp` trusts the first `x-forwarded-for` hop from anyone. Here only a gateway-signed IP is trusted.

## 7. Before any public claim

- Cite only rows marked ✔ above, with the test name.
- Never call this "production-ready", "secure" without qualification, or "OAuth/OIDC compliant".
- The load numbers are for one laptop, with everything on one machine (`bench/results/gateway-load.md`).
