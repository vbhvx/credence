# Credence + Portico: application structure record

This record applies `Ideas/Docs/App_Structure_Standard.md` to P6 (Identity and edge). The archetype is **B, a developer platform with a console**. Every Build or Adapt row points at code in this repo. Every N/A row gives its reason.

**Auth decision (standard §5.3 and §7, one approach).** Identity *is* this project, so it is built here rather than taken from a provider (the standard's §7 exception for Latch and Credence).

- People sign in with an email and a password. Passwords are hashed with Argon2id (`src/credence/passwords.ts`).
- Each sign-in creates a server-side session that carries a rotating refresh token. The browser holds that token only as an HttpOnly cookie, scoped to `/v1/auth` with `SameSite=Strict`.
- Requests carry five-minute ES256 access tokens.
- Machines use scoped API keys at the gateway.
- There is exactly one human login flow, and it is the same in the console and in the API.

| Section | Status | Notes or reason |
|---|---|---|
| 1 Landing | Build | `public/landing/index.html`, served at `/`. It names the category on the first screen ("Identity and gateway for API teams"), with one hard fact (106 tests on Postgres 16). The primary call to action is "Open the console" and the secondary is "See the gateway". Every claim maps to a test or to `docs/SECURITY_REVIEW.md`. It shows no testimonials, logos or user counts, and calls itself a portfolio project. Built with the `design-taste-frontend` kit: the gate result was `OPEN 1`, and the waivers are in `public/landing/.taste-skill/waivers.json`. |
| 2 Explore | Adapt | No signup is needed to see the product: the landing page shows the console's key list, a real audit-verify run and the real test run. The seeded demo organization (`npm run dev`) gives a working console in one command. |
| 2 Pricing | Adapt | The Enclave plans (free, pro, enterprise) exist as quota tiers only (`src/shared/plans.ts`) and are shown in the console as "Plan pro: 250,000 requests a day". There are no prices and nothing is sold, so there is no pricing page. |
| 2 About | Adapt | The landing footer and the README say it is a portfolio project. There is no separate `/about` page because it would repeat the README. |
| 2 Contact | Adapt | Repository issues and the README. There is no form, so there is no spam surface, and no public remote yet. |
| 2 Documentation | Build | `README.md` covers the quick start, API, decisions and limits. Also: `docs/BLUEPRINT.md`, `docs/SECURITY_REVIEW.md`, `bench/results/gateway-load.md`, and the route config format in `config/portico.routes.json`. |
| 3 Sign up / Log in | Build | `POST /v1/auth/signup` and `/login`, plus the console sign-in screen. Passwords use a length rule (12 to 128 characters) with no composition rules. Login gives a generic 401 and is throttled per IP and per account in Postgres. |
| 4 Email verification | N/A | No email is sent: the safety boundary is no real personal data and no external services. This is also why signup can enumerate accounts (stated in SECURITY_REVIEW §3). |
| 4 OTP | N/A (next) | No second factor yet. It would be the next control for sensitive actions such as key creation and signing-key rotation. |
| 4 OAuth | N/A | No third-party identity providers. Credence is the identity provider, and adding social login would bring in external services. |
| 4 Password recovery | N/A | Needs email delivery (see above). An operator can disable a user, which kills every session at once (`revocation.test.ts`). |
| 5 Onboarding | Adapt | Signup creates a personal organization where the user is owner, so the first API key can be created at once. The README has a three-command first-call guide with curl. |
| 6 Main workspace | Build | The console at `/console` (`web/`). |
| 7 Dashboard | Build | Console Overview: gateway requests today against the plan, active keys, and gateway denials in the last 24 hours, each linking to its page. |
| 7 Explore / Discover | N/A | There are few objects per organization; navigation covers them. |
| 7 Products / Services | N/A | Not a catalogue product. |
| 7 Projects / Workspace | Build | Organizations (with the switcher), members with roles, and API keys. All of it is permission-checked by role and by RLS. |
| 7 Analytics / Reports | Build | Console Gateway page: the route table, daily counters per key and per org, decisions in the last 24 hours, and the access log with request ids. The load test results are in `bench/results/`. |
| 7 Notifications | N/A | No webhook or alert delivery yet. Security events are listed under Sessions → "Your security events". |
| 7 Messages / Inbox | N/A | Users do not communicate. |
| 7 User profile | Adapt | The name and email are shown in the sidebar and returned by `GET /v1/me`. There is no edit form; profile editing is not part of identity-and-edge. |
| 8 Settings | N/A | No preferences change behaviour. |
| 8 Billing / Subscription | N/A | Nothing is charged. Plans are quota tiers only. |
| 8 Security settings | Build | Sessions page: every session with its client, last refresh and status, plus Revoke and "Sign out everywhere". It also shows the personal audit chain (sign-ins, failed logins, refresh reuse). Signing-key rotation is for platform admins. |
| 8 Help and support | Adapt | README "Known limits" and SECURITY_REVIEW. |
| 9 Logout | Build | `POST /v1/auth/logout` revokes the server session and clears the cookie; `logout-all` revokes every session. |
| 9 Deactivation | Adapt | `users.disabled_at` stops every session at once (tested). It is set by an operator only; there is no self-service screen. |
| 9 Deletion | N/A (next) | Not built. It must keep audit chains intact, so personal fields would need redaction rather than row deletion, and the org-ownership transfer rules need design first. |

## Routes

| Route | What |
|---|---|
| `/` | Landing page (Credence static, also reachable through Portico) |
| `/console`, `/console/{members,keys,sessions,audit,gateway,signing-keys}` | Console SPA |
| `/v1/*` | Credence API |
| `/.well-known/jwks.json` | Public signing keys |
| `/_portico/health`, `/_portico/routes` | Gateway endpoints (Portico only) |
| `/api/echo/*` | Demo upstream behind the gateway (route `echo`) |

## Quality gates (standard §8) as they apply

- **Unauthorized access is blocked:**
  - `rbac.test.ts`: non-members get 404 on every org resource.
  - `rls.test.ts`: database-level isolation.
  - `revocation.test.ts`.
- **Tokens are single-use, expiring and hashed:**
  - Refresh tokens are stored as SHA-256 (`refresh-rotation.test.ts`).
  - API keys are stored as SHA-256 (`rls.test.ts` and `jwks.test.ts` check what is stored).
- **Rate limits:** login, signup and the gateway (`auth.test.ts`, `limits.test.ts`).
- **No enumeration:** login only. Signup is the stated exception.
- **CSRF and cookie flags:** `auth.test.ts` "browser mode".
- **Per-tenant checks on every query:** application checks plus RLS.
- **Secrets only in env:** `CREDENCE_KEK`, `GATEWAY_SIGNING_SECRET` and the database URLs. Logs are redacted.
- **Dependency audit:** run manually, 0 findings; there is no CI.
- **Honesty:**
  - The landing page and the sign-in screen say "portfolio project" and "Demo data only".
  - The seeded people and organization are invented and use `.example` addresses.
