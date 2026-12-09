# P6 Identity and Edge (Credence + Portico): Engineering Blueprint

> An identity service (Credence) and an API gateway (Portico) that share one Postgres. Credence issues sessions, short-lived JWTs, rotating refresh tokens and hashed API keys, scoped to organizations with roles. Every security event lands in a hash-chained audit log. Portico authenticates each request by JWT or API key and enforces rate limits and quotas with atomic Postgres counters. It also strips spoofable identity headers and carries one request id from the edge to the upstream.

| Field | Value |
|---|---|
| **Status** | Built locally (stages 1–9 written before code; 10–12 record what was built). Not deployed. |
| **Archetype** | B developer platform with a console (see `App_Structure_Standard.md`) |
| **Programme** | P6 Identity and edge: 10 Credence (this repo, first), 12 Latch (read, reused, not modified), 14 Portico (this repo), 6 Enclave (tenant model read from `7_Fellow`, not modified) |
| **Related files** | `docs/STRUCTURE.md`, `docs/SECURITY_REVIEW.md`, `README.md`, `bench/results/`, consumer: `Ideas/Project-Blueprints/05-Mini-Payments-Rail.md` |
| **Safety boundary** | Portfolio project. Demo data only, no real personal data. No compliance claims (SOC 2, OAuth/OIDC certification). Programme guardrail: **security review before public claims**. Every claim in README or landing must trace to a test or to `docs/SECURITY_REVIEW.md`. |

Fill the 12 stages in order. **Stage 10 (implementation) did not start until stages 1 to 9 were written.**

---

## 1. Understand the problem

- **Users:**
  - (a) Developers of downstream services (first: the Mini Payments Rail, blueprint 05), who need callers authenticated, scoped and throttled before a request reaches them.
  - (b) Organization admins who create API keys, manage members and need to answer "who did what".
  - (c) End users signing in to a console.
  - (d) You, proving the security properties with tests instead of asserting them.
- **Problems (in their words):**
  - "A leaked refresh token works forever."
  - "Revoking a key takes minutes to propagate."
  - "Our rate limit lets 3× the burst through when clients go parallel."
  - "Upstream trusts `X-User-Id`, and anyone can send that header."
  - "The audit log is a table anyone with DB access can edit."
  - "We can't follow one request from the edge to the service."
- **Use cases:**
  1. Sign up, sign in, get a short-lived access token, and refresh it silently. A stolen refresh token that gets replayed kills the whole session.
  2. An org admin issues a scoped, expiring API key for the payments service. The plaintext is shown once, and revoking it fails the very next request.
  3. A merchant integration calls `/api/...` through Portico with that key. It gets rate-limited and quota-capped exactly, even with 200 parallel connections.
  4. An auditor views the org's audit log and verifies that the hash chain is intact.
  5. An operator rotates the JWT signing key with no downtime and no token rejected early.
- **Constraints:** single developer, a few days, local Postgres 16 only (no Redis, no cloud KMS), TypeScript/Fastify/zod/raw SQL to match the siblings (`12_Latch`, `49_Counterpoint`).
- **Non-goals:**
  - OAuth 2.0 / OIDC provider certification, third-party social login, MFA (listed as next work).
  - Email delivery (so no email verification or password reset in v1; see STRUCTURE.md).
  - Multi-region.
  - Redis-backed limits.
  - Billing.
  - WAF or bot management.

## 2. Define requirements

**Functional**
- FR-1 Sign-up and login with email + password; passwords hashed with **Argon2id** (not bcrypt; see §4 decisions).
- FR-2 Server-side sessions (one per login) listable and revocable by their owner; logout and logout-everywhere.
- FR-3 Short-lived JWT access tokens (ES256, 5 minutes) carrying `sub`, `sid`, `org`, `role`, `iss`, `aud`, `exp`, `jti`, with a `kid` header.
- FR-4 Opaque refresh tokens that rotate on every use; reuse of a spent refresh token revokes the whole family (session).
- FR-5 Organizations with the five Enclave roles (owner, admin, member, viewer, guest) and a permission matrix; role grants capped at the granter's rank; last-owner protection.
- FR-6 API keys per org: `crd_<prefix>_<secret>` format, stored as prefix + SHA-256 hash, with scopes, optional expiry, revoke, per-key rate (tokens/sec + burst) and optional daily quota.
- FR-7 Hash-chained, append-only audit log per org (and per user for personal security events) with a verify endpoint and a published chain head.
- FR-8 JWKS endpoint and signing-key rotation (active → retiring → retired) with overlap.
- FR-9 Portico: proxy requests to upstreams by a versioned route config (longest prefix match), auth mode per route (`none`, `jwt`, `api_key`, `any`), required scopes (keys) and minimum role (JWT).
- FR-10 Portico: per-key (or per-user for JWT) token-bucket rate limit and per-key + per-org daily quota, both as atomic Postgres operations.
- FR-11 Portico: request id accepted or generated at the edge, forwarded upstream, returned to the client, written to the access log and to Credence audit rows.
- FR-12 Portico: strip client-supplied internal headers; add signed identity headers that upstreams verify.
- FR-13 Console: sign in, orgs and members, API keys (create/revoke), sessions (list/revoke), audit log with verify, gateway routes, usage; plus a landing page.

**Non-functional**
- NFR-1 Security properties hold under concurrency: no double-spend of a refresh token, no rate/quota overrun.
- NFR-2 Tenant isolation enforced twice: in application checks and by Postgres RLS for a **non-superuser, NOBYPASSRLS login role**.
- NFR-3 Revocation (sessions, keys) is effective on the next request (no cache window).
- NFR-4 Measured gateway throughput and latency are published with the setup; no unmeasured claims.
- NFR-5 Every security decision is test-backed; `docs/SECURITY_REVIEW.md` lists what is verified and what is not.

**Acceptance criteria** (one per requirement; each maps to tests in §11)
- FR-1: a stored password column starts with `$argon2id$`; login with the wrong password and login with an unknown email both return the same 401 body, and both run one Argon2id verify.
- FR-2: after `DELETE /v1/sessions/:id`, an access token from that session gets 401 on the very next call at Credence and at Portico.
- FR-3: tokens with `alg: none`, HS256 signed with the public key, a wrong `aud`, a wrong `iss`, expired, or an unknown `kid` are all rejected.
- FR-4: presenting a refresh token twice → 401, the session is revoked, the newest token in the family also fails, and an audit `refresh.reuse_detected` row exists.
- FR-5: an admin cannot grant `owner`; the last owner cannot leave or be demoted; non-members get 404.
- FR-6: the DB never contains the secret; a revoked or expired key → 401 on the next gateway call; a key missing a scope → 403.
- FR-7: editing or deleting any audit row (as the owner role with the trigger disabled) makes `verify` report the first broken seq.
- FR-8: after rotation, old tokens verify until retire, new tokens carry the new kid, and retired kids are rejected.
- FR-9…12: covered by gateway integration tests and the load test.
- FR-13: Playwright screenshots of every console page with real data.

## 3. Identify invariants

Each one has an automated check (see §11 for the test file).

- **INV-1 Password storage.** Only Argon2id PHC strings are stored; plaintext passwords never reach the DB or logs.
- **INV-2 Refresh single use.** A refresh token can be exchanged at most once. Under any interleaving of concurrent requests, at most one exchange succeeds per token.
- **INV-3 Reuse kills the family.** Presenting an already-used refresh token revokes its session and every token in that family. No token from the family works afterwards.
- **INV-4 Immediate revocation.** A revoked or expired session, or a revoked or expired API key, fails authentication on the next request at both Credence and Portico.
- **INV-5 Token validity.** An access token is accepted only if all of these hold:
  - it is ES256 signed by a published key (active or retiring);
  - `iss` and `aud` match;
  - `exp` is in the future and `nbf`/`iat` are not;
  - its session is live.

  The algorithm comes from the server allow-list, never from the token header.
- **INV-6 Secrets at rest.** API-key secrets and refresh tokens are stored only as SHA-256 digests. Signing private keys are stored only AES-256-GCM encrypted. Every secret comparison runs in constant time over fixed-length digests.
- **INV-7 RBAC.**
  - A user acts in an org only through a membership.
  - Each action requires the role's permission.
  - Nobody grants a role above their own rank.
  - An org always has at least one owner.
- **INV-8 Tenant isolation.**
  - The runtime DB roles (`credence_app`, `portico_app`) are `NOSUPERUSER NOBYPASSRLS` and do not own the tables.
  - With tenant context for org A, no query returns, updates or inserts rows of org B, and with no context no tenant rows are visible.
  - Every table holding tenant or user data has RLS enabled. The only cross-tenant paths are a fixed, named list of `SECURITY DEFINER` functions.
- **INV-9 Audit integrity.**
  - Audit rows are insert-only. The runtime role has no INSERT/UPDATE/DELETE grant; appends go only through `credence.audit_append`. A trigger blocks UPDATE and DELETE even for the owner.
  - For each chain, `seq` is gap-free from 1 and `hash[n] = SHA-256(fields[n] ‖ hash[n-1])`.
  - Any edit, deletion or reorder is detected by `verify`. Truncating the tail is detected against an externally recorded head.
- **INV-10 Rate limit.** For one bucket with capacity B and refill r/s, the number of admitted requests in any interval of length t is at most B + r·t, no matter how many concurrent connections are used.
- **INV-11 Quota.**
  - A key's daily counter and its org's daily counter never exceed their limits.
  - For N concurrent requests against remaining quota q, exactly min(N, q) are admitted.
  - A request admitted by one counter but denied by the other consumes neither.
- **INV-12 Header integrity.**
  - Upstreams receive identity headers (`x-portico-*`) only from Portico. Every client-supplied `x-portico-*`, `x-credence-*` and `x-forwarded-*` header is removed at the edge.
  - Upstreams accept identity only with a valid HMAC signature less than 60 s old.
- **INV-13 Traceability.** Every response carries `x-request-id`. The same id appears in the upstream request, the access log row and any Credence audit row the request caused. Malformed inbound ids are replaced, never passed through.
- **INV-14 Key rotation.**
  - Exactly one signing key is `active`.
  - JWKS publishes `active` and `retiring` keys only.
  - A key can be retired only after it has been `retiring` for at least the access-token TTL plus skew, unless forced.

## 4. Design the architecture

```
                     ┌──────────────────────── Portico :8400 (edge) ─────────────────────────┐
 client ── HTTPS ──► │ request id → strip internal headers → match route (longest prefix)    │
 (browser, SDK,      │   → authenticate (JWT via JWKS | API key via credence.lookup_api_key) │
  payments rail)     │   → session/key live? (definer fn, every request, no cache)           │
                     │   → rate bucket (1 atomic UPSERT) → quotas (portico.admit, row locks) │
                     │   → sign identity headers (HMAC) → proxy → access log (batched)       │
                     └──────────────┬──────────────────────────────┬────────────────────────┘
                                    │ / , /v1/*, /console (auth none)   │ /api/echo/* (auth any)
                                    ▼                              ▼
              Credence :8401 (identity API, console, landing)   Echo upstream :8402
              users · orgs · sessions · refresh · keys ·        verifies x-portico-signature,
              audit · JWKS · signing keys                       echoes identity + request id
                                    │
                                    ▼
          Postgres 16:
            credence.*  (RLS)
            portico.*   (RLS on tenant tables)
          Roles:
            credence_owner   owns the tables, runs migrations
            credence_app     NOSUPERUSER NOBYPASSRLS
            portico_app      NOSUPERUSER NOBYPASSRLS
```

- **Components and ownership.**
  - Credence owns identity state and is the only writer of `credence.*`.
  - Portico owns `portico.*` (buckets, quota counters, access log). It reads identity state only through `SECURITY DEFINER` functions: `lookup_api_key`, `session_status`, `org_limits` and `member_role`.
  - The echo upstream owns nothing. It shows how an upstream should verify the gateway.
- **Boundaries.**
  - Clients may call only Portico in the intended deployment. Credence also listens directly for tests and dev, and it trusts the client IP only from a signed gateway header.
  - Portico may call the Credence JWKS (HTTP) and its definer functions (SQL), never Credence tables.
  - Upstreams trust only signed `x-portico-*` headers.
- **Communication.** Everything is synchronous HTTP and SQL. There is no queue. Access logs are buffered in memory and flushed in batches (losing ≤ 250 ms of logs on crash is accepted; quotas are not affected because counters are written synchronously).
- **Decisions and rejected alternatives**
  - **Argon2id** (m = 64 MiB, t = 3, p = 1, as in Latch's code). Rejected: bcrypt. It has a 72-byte input truncation, is not memory-hard, and the idea list flags a bcrypt-vs-Argon2id inconsistency for Latch. Latch's code uses Argon2id, and so does this repo.
  - **JWT + server session check** on every request. Rejected: pure stateless JWT, because revocation would wait up to the TTL (breaks INV-4). Rejected: opaque tokens only (Latch's choice), because the gateway would need an introspection round trip anyway, and JWTs let upstreams read claims. The cost is one indexed lookup per request; it is measured in the load test.
  - **ES256** via `jose`, with the algorithm pinned by the server. Rejected: HS256 shared secret, because every verifier could mint tokens. Rejected: hand-rolled JWT parsing, which is where alg confusion bugs live.
  - **Refresh family = session.** Strict reuse detection with no grace window: two tabs racing a refresh log the user out. Rejected: a grace window, which lets an attacker who races the victim keep a token.
  - **API key = prefix + SHA-256(secret).** The prefix is an indexed public id, so lookup is O(1). The secret has 256 bits of entropy, so a fast hash is enough. Rejected: Argon2 for keys, which would cost ~50 ms on every gateway call for no gain on high-entropy secrets. Rejected: storing the plaintext.
  - **RLS without FORCE, plus a separate owner role.** Rejected: Latch's `app.bypass_rls` GUC. Any session can set a custom GUC, so one injected `set_config` call would disable RLS. Here there is no bypass switch at all. The runtime roles are not owners and are NOBYPASSRLS, and the few legitimate cross-tenant reads are named definer functions with fixed outputs. Also unlike Latch, tests log in *as* the app role (`LOGIN`), not `SET ROLE` from a superuser connection.
  - **Rate limit = token bucket in one atomic `INSERT … ON CONFLICT DO UPDATE … WHERE` statement.** Rejected: an in-process limiter, which is wrong as soon as there are two replicas and is what Latch's README admits. Rejected: Fellow's fixed window, which allows 2× burst at window edges and keeps incrementing past the limit.
  - **Quotas = conditional increments under row locks in one plpgsql function.** This also fixes the "admitted by key quota, denied by org quota, still counted" leak.
  - **Route config as a versioned JSON file**, reviewed like code and validated by zod at boot. Rejected: routes editable in the console, which would need an operator role and change audit, and so a larger attack surface for v1. The console shows routes read-only.
  - **Gateway → upstream trust by HMAC-signed headers.** Rejected: network trust alone (any pod could spoof). Rejected: mTLS, which is out of scope locally and listed as next work.

## 5. Design the data model

```
credence.users(id uuid pk, email text, name text, password_hash text, is_platform_admin bool,
               created_at, disabled_at)                       unique(lower(email))
credence.orgs(id uuid pk, name, slug unique, plan text check in (free,pro,enterprise),
              api_daily_quota int null, created_at)
credence.memberships(org_id fk, user_id fk, role check in (owner,admin,member,viewer,guest),
                     created_at, pk(org_id,user_id))                    index(user_id)
credence.sessions(id uuid pk, user_id fk, active_org_id fk null, created_at, last_used_at,
                  expires_at, revoked_at, revoke_reason, ip inet, user_agent)
credence.refresh_tokens(id uuid pk, session_id fk, user_id fk, token_hash bytea unique,
                        parent_id null, created_at, expires_at, used_at)
credence.api_keys(id uuid pk, org_id fk, prefix text unique, secret_hash bytea, name,
                  scopes text[], created_by fk, created_at, expires_at, revoked_at,
                  last_used_at, rate_per_sec real, burst int, daily_quota int null)
credence.audit_log(id bigserial, chain text, seq bigint, org_id null, user_id null,
                   actor_user_id, actor_key_id, action, target, ip, request_id,
                   metadata jsonb, created_at, prev_hash bytea, hash bytea, unique(chain,seq))
credence.audit_heads(chain pk, seq, hash)
credence.signing_keys(kid pk, alg, public_jwk jsonb, private_jwk_enc bytea,
                      status check in (active,retiring,retired), created_at, activated_at,
                      retiring_at, retired_at)         unique partial index: one active
credence.auth_throttle(key_hash, window_start, count, pk)   -- login/signup throttling
portico.rate_buckets(bucket text pk, tokens float8, updated_at timestamptz)
portico.quota_counters(org_id, subject text, period date, used int, pk(subject,period))
portico.access_log(id bigserial, ts, request_id, route_id, method, path, status, latency_ms,
                   org_id null, key_id null, user_id null, auth text, decision text, client_ip)
```

- **Constraints:**
  - `CHECK (used >= 0)`, role and plan enums, one active signing key (partial unique index), `unique(chain, seq)`.
  - Foreign keys everywhere, with `ON DELETE CASCADE` from org to memberships and keys.
  - Audit rows are never cascaded, so `audit_log.org_id` has no FK and the history survives org deletion.
- **RLS:**
  - Enabled on `users, orgs, memberships, sessions, refresh_tokens, api_keys, audit_log, audit_heads, quota_counters, access_log`.
  - Context comes from `set_config('app.user_id'|'app.org_id', …, true)`, which is transaction-scoped and so safe with pooling (Latch's pattern).
- **Lifecycle:**
  - Sessions expire absolutely after 30 days, and refresh tokens after 14 days.
  - Expired buckets and counters are prunable.
  - The access log is retained for 30 days (prune function).
  - The audit log is retained forever. Personal fields (ip, email in metadata) are minimised, and the account-deletion story is in STRUCTURE.md.

## 6. Design interfaces and contracts

- **Credence REST (`/v1`), zod-validated, strict bodies:**
  - Auth:
    - `POST /auth/signup`, `POST /auth/login`, `POST /auth/refresh` (body token or HttpOnly cookie + `x-csrf: 1`), `POST /auth/logout`, `POST /auth/logout-all`, `POST /auth/switch-org`
    - `GET /me`
  - Sessions: `GET /sessions`, `DELETE /sessions/:id`
  - Orgs: `GET|POST /orgs`
  - Members: `GET|POST /orgs/:org/members`, `PATCH|DELETE /orgs/:org/members/:user`
  - Keys: `GET|POST /orgs/:org/keys`, `DELETE /orgs/:org/keys/:id`
  - Audit: `GET /orgs/:org/audit`, `GET /orgs/:org/audit/verify`, `GET /orgs/:org/audit/head`, `GET /me/audit`
  - Signing keys: `GET /admin/signing-keys`, `POST /admin/signing-keys/rotate`, `POST /admin/signing-keys/:kid/retire` (platform admin)
  - Public: `GET /.well-known/jwks.json`, `GET /healthz`
- **Portico:**
  - Every non-`/_portico` path is matched against `config/portico.routes.json`.
  - `GET /_portico/health`
  - `GET /_portico/routes` (JWT)
  - Usage is served by Credence at `GET /v1/orgs/:org/usage` (`usage:read`), which reads `portico.quota_counters` and `portico.access_log` through RLS. This changed from the planned `/_portico/usage` so that one service owns authorization for tenant reads.
- **Gateway → upstream headers:**
  - Headers: `x-request-id`, `x-portico-ts`, `x-portico-auth` (`jwt|api_key|none`), `x-portico-org`, `x-portico-subject`, `x-portico-key-id`, `x-portico-scopes`, `x-portico-client-ip`, `x-portico-route`, `x-portico-signature: v1=<hex>`.
  - The signature is HMAC-SHA256 over those header values joined with `\n`, in a fixed order, plus method and path.
- **Client-visible gateway headers:**
  - `x-request-id`
  - `ratelimit-limit`, `ratelimit-remaining`
  - `retry-after` on 429
  - `x-quota-remaining`
- **Errors:**
  - Shape: `{ "error": { "code": "STABLE_CODE", "message": "...", "requestId": "..." } }`.
  - Codes: `UNAUTHENTICATED` 401, `FORBIDDEN` 403, `NOT_FOUND` 404 (also for cross-tenant), `VALIDATION_FAILED` 400, `CONFLICT` 409, `RATE_LIMITED` 429, `QUOTA_EXCEEDED` 429, `UPSTREAM_TIMEOUT` 504, `UPSTREAM_UNAVAILABLE` 502.
  - Auth failures never say which check failed.
- **Versioning:** URL prefix `/v1`. JWT claims are additive only. The signature scheme is versioned (`v1=`).

## 7. Design business logic

- **Permissions** (Enclave roles; rank guest 0 < viewer 1 < member 2 < admin 3 < owner 4):

  | Permission | owner | admin | member | viewer | guest |
  |---|---|---|---|---|---|
  | org:read | ✓ | ✓ | ✓ | ✓ | ✓ |
  | members:read | ✓ | ✓ | ✓ | ✓ | |
  | members:manage | ✓ | ✓ | | | |
  | keys:read | ✓ | ✓ | ✓ | | |
  | keys:manage | ✓ | ✓ | | | |
  | audit:read | ✓ | ✓ | | | |
  | usage:read | ✓ | ✓ | ✓ | ✓ | |
  | org:delete / transfer | ✓ | | | | |

  - The grant rule is `rank(target role) ≤ rank(granter)`, and the granter needs `members:manage`.
  - Demoting or removing the last owner → 409.
  - Non-members get 404 (anti-enumeration, Latch's rule).
- **Refresh state machine:** `issued → used` (rotated) or `issued → revoked` (family revoked). Presenting a `used` token triggers the transition `session → revoked(reason=refresh_reuse)`, and the whole family follows. A token never moves back out of a terminal state.
- **Signing key state machine:** `active → retiring → retired`. Rotation is one transaction: insert new active, move the old active to retiring.
- **API key validity:** `revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())`, and the secret digest matches (constant time).
- **Gateway admission order:**
  1. authenticate
  2. route authorization (scopes or minRole)
  3. rate bucket
  4. quotas
  5. proxy

  Denials in steps 1 and 2 cost nothing. A rate denial costs no quota.
- **Validation:**
  - Email ≤ 254 characters, lowercased.
  - Password 12–128 characters (length rule, no composition rules, per the standard §5.3).
  - Scopes match `^[a-z][a-z0-9_.-]*:[a-z]+$`, and at most 20 per key.
  - Request id matches `^[A-Za-z0-9._-]{8,128}$`.

## 8. Map data and control flows

1. **Refresh rotation (FR-4).** `POST /v1/auth/refresh` → SHA-256(token) → `credence.refresh_lookup(hash)` (definer) → if unknown: 401. If `used_at` is set: revoke the session, its tokens and the family, audit `refresh.reuse_detected`, then 401. Otherwise, in one transaction under `app.user_id`:
   - `UPDATE refresh_tokens SET used_at=now() WHERE id=$1 AND used_at IS NULL RETURNING`. The conditional update is the race arbiter: if 0 rows come back, another request won, so treat it as reuse.
   - Check the session is live.
   - Insert the child token.
   - Sign the JWT.
   - Audit `session.refreshed`.

   Then return the token pair.
2. **Gateway request with an API key (FR-9/10/12).**
   - Edge: request id (validated or new), strip `x-portico-*|x-credence-*|x-forwarded-*|forwarded`, then route match.
   - Key: parse `crd_<prefix>_<secret>` → `credence.lookup_api_key(prefix)` → constant-time compare of SHA-256(secret) with the stored hash → validity, then scopes.
   - Admission: bucket UPSERT (allowed?) → `portico.admit(key, org, key_quota, org_quota)` (locks both counter rows, checks, increments both or neither).
   - Proxy: build the signed headers → fetch the upstream with a timeout → stream the response back with `x-request-id`, rate and quota headers.
   - Log: enqueue the access-log row.
3. **Key revocation taking effect (INV-4).** `DELETE /v1/orgs/:org/keys/:id` sets `revoked_at` and audits `key.revoked` under the org context. The next gateway request reads the row through `lookup_api_key` (no cache) → 401.
4. **Key rotation (FR-8).** `rotate` inserts a new key as `active` and moves the old one to `retiring`. Credence signs with the new kid. On an unknown kid, Portico's remote JWKS refetches (with a cooldown). `retire` is refused until `now − retiring_at ≥ TTL + 60 s`. After retire, the kid is gone from JWKS and tokens signed with it fail.

## 9. Identify failure and security cases

| Case | Must hold | Handling | Test |
|---|---|---|---|
| Stolen refresh token used after the victim refreshed | INV-3 | reuse → revoke the family | `refresh-rotation.test.ts` |
| Two concurrent refreshes with the same token | INV-2 | conditional UPDATE arbiter | 20-parallel test |
| Revoked session still holding a JWT | INV-4 | per-request `session_status` | `revocation.test.ts` (Credence + Portico) |
| Revoked or expired key | INV-4 | per-request lookup, no cache | `gateway.test.ts`, `revocation.test.ts` |
| `alg:none`, HS256-with-public-key, RS256, wrong aud/iss, expired, nbf, unknown kid, bit flips | INV-5 | `jose` with an algorithm allow-list, required claims | `jwt.test.ts` (incl. fast-check mutation) |
| Timing attack on key or token compare | INV-6 | SHA-256 to fixed length + `timingSafeEqual`; dummy Argon2 verify for unknown emails | `timing.test.ts` |
| Account enumeration on login | FR-1 | identical 401 body and comparable latency | `timing.test.ts` |
| Admin escalates to owner; last owner leaves | INV-7 | rank rule, last-owner guard | `rbac.test.ts` (fast-check over role pairs) |
| Forgotten `WHERE org_id` in a query | INV-8 | RLS as a non-superuser login role | `rls.test.ts` |
| App DB credentials used to rewrite the audit log | INV-9 | no grants + trigger + hash chain | `audit.test.ts` |
| DB owner tampers with the trigger disabled | INV-9 | verify reports the first bad seq | `audit.test.ts` |
| 200 parallel requests on one key | INV-10, INV-11 | atomic SQL | `limits.test.ts`, load test |
| Client sends `x-portico-org: victim` | INV-12 | strip at the edge + HMAC at the upstream | `gateway.test.ts` |
| Direct call to the upstream, bypassing the gateway | INV-12 | the upstream requires a valid signature | `gateway.test.ts` |
| Spoofed `x-forwarded-for` to dodge login throttling | FR-1 | Credence trusts the client IP only from a signed gateway header | `gateway.test.ts` |
| Malicious `x-request-id` (log injection) | INV-13 | regex; otherwise replaced | `gateway.test.ts` |
| Upstream slow or down | availability | 10 s timeout → 504; connection error → 502; the quota was already consumed (documented) | `gateway.test.ts` |
| Signing key compromise | INV-14 | rotate + retire (forced); old tokens die at retire | `jwks.test.ts` |
| Password brute force | FR-1 | Postgres fixed-window throttle per IP and per account | `auth.test.ts` |
| Oversized or malformed bodies | — | zod strict schemas, 1 MiB body limit | `auth.test.ts`, `gateway.test.ts` |
| Postgres down | fail closed | gateway → 503, no admission | `gateway.test.ts` (closed-pool drill) |

## 10. Implement incrementally

1. **Slice 1:** migrations, roles, RLS, definer functions; RLS test as a login role.
2. **Slice 2:** Credence auth: signup/login (Argon2id), sessions, ES256 JWT + JWKS + encrypted signing keys, refresh rotation with reuse detection.
3. **Slice 3:** orgs/members RBAC, API keys, hash-chained audit log + verify.
4. **Slice 4:** Portico: route config, request id, header stripping/signing, JWT and key auth, rate bucket and quotas, access log; echo upstream.
5. **Slice 5:** console UI + landing; Playwright screenshots.
6. **Slice 6:** load test, security review, docs.

Built in this order, with one commit per feature (see `git log`), except that the load test from slice 6 ran before slice 5 so that the landing page could quote measured numbers.

## 11. Test and verify

106 tests in 11 files, all against Postgres 16, connected as the real roles. The traceability table (requirement → invariant → test) is `docs/SECURITY_REVIEW.md` §4.

| Requirement | Invariants | Tests |
|---|---|---|
| FR-1 | INV-1, INV-6 | `auth.test.ts`, `timing.test.ts` |
| FR-2, FR-4 | INV-2, INV-3, INV-4 | `refresh-rotation.test.ts`, `revocation.test.ts` |
| FR-3, FR-8 | INV-5, INV-14 | `jwt.test.ts`, `jwks.test.ts` |
| FR-5 | INV-7, INV-8 | `rbac.test.ts`, `rls.test.ts` |
| FR-6 | INV-4, INV-6 | `revocation.test.ts`, `timing.test.ts`, `gateway.test.ts` |
| FR-7 | INV-9 | `audit.test.ts` |
| FR-9, FR-12 | INV-12 | `gateway.test.ts` |
| FR-10 | INV-10, INV-11 | `limits.test.ts`, `bench/gateway-load.ts` |
| FR-11 | INV-13 | `gateway.test.ts` |
| FR-13 | n/a | Playwright screenshots in `docs/screenshots/` |
| NFR-4 | n/a | `bench/results/gateway-load.{json,md}` |

Every failure case in stage 9 has a test, and the fail-closed drill is in `gateway.test.ts`. The exceptions are the ones listed as not verified in the security review: Argon2 memory exhaustion, request smuggling and multi-replica key caches.

## 12. Deploy and observe

Local only (no deploy; the programme guardrail requires the security review first).

- **Logs:** structured JSON (pino) with redaction. Portico writes one `access` line per request (request id, route, org, key, decision, status, latency) and keeps a Postgres access log that drives the console's usage page.
- **Health:** `/healthz` and `/_portico/health` both touch the database.
- **Runbook:**
  - rotate the signing key (console or `POST /v1/admin/signing-keys/rotate`), then retire the old key once the TTL plus skew has passed;
  - revoke a key or session;
  - verify an org's audit chain and record its head externally.
- **Known limits:** `README.md` "Known limits".
- **Next, driven by evidence:**
  - Locate the throughput plateau first. The 16-key run did not help, so profile the single process against the org-quota row.
  - Add a hashing semaphore.
  - Add body signing or mTLS to upstreams.

---

## Definition of done
- [x] Stages 1 to 9 written before code
- [x] Every invariant has an automated check
- [x] Every failure case in stage 9 has a test or a drill (exceptions listed in SECURITY_REVIEW §3)
- [ ] Deployed, observable and documented (observable and documented; not deployed, by design)
- [x] Limits stated honestly; outreach cites only what exists
