# User flow (reduced scope)

Credence is infrastructure (identity service plus the Portico gateway), never deployed. The owner decided to implement only the parts of the Rivet user flow that an identity service should itself demonstrate. Everything else is intentionally not applicable.

## Implemented

### Public pages (section 1 and 2)
Static files in `public/landing/`, served at the site root, no inline scripts (the CSP only allows the landing page's hashed ones).

| Page | Path |
|---|---|
| Landing (nav and footer link to every page, Log in and Sign up buttons) | `/` |
| Explore (modules of Credence and Portico) | `/explore.html` |
| Pricing (Free 5,000 / Pro 250,000 / Enterprise unlimited requests a day, from `src/shared/plans.ts`; plan buttons go to `/console/?mode=signup&plan=<id>`, which shows the chosen plan on the sign-up form) | `/pricing.html` |
| About | `/about.html` |
| Contact (a `mailto:` link; nothing is saved) | `/contact.html` |
| Docs (quick start, configuration, authentication, API reference, deployment, testing) | `/docs.html` |

Every page ends with a Sign up / Log in call to action pointing at the console (`/console/`).

### Account access and verification (sections 3 and 4), on the existing auth
Extends `src/credence/routes/auth.ts`, sessions, access JWTs and the audit chain; nothing is duplicated. New code: `routes/account.ts`, `totp.ts`, `mfa.ts`, `mailer.ts`; migration `db/migrations/003_account_flow.sql` (additive).

- **Email verification.** Sign-up sends a link (24 h, single use) and does not block. `GET /v1/me` reports `emailVerified`. `POST /v1/auth/verify-email`, `POST /v1/auth/verify-email/resend`. The console shows a banner with "Resend the link" until verified, and `/console/verify-email?token=` completes it.
- **Password reset.** `POST /v1/auth/password/forgot` always answers 202 (no user enumeration; unknown or disabled accounts get no mail), `POST /v1/auth/password/reset` sets the password, marks the address verified and revokes every session and refresh token. Link valid 1 h, single use. Console: "Forgot password?" and `/console/reset-password?token=`.
- **Two-factor (authenticator app and recovery codes).** Own RFC 6238 TOTP (SHA-1, 6 digits, 30 s, +-1 step, a step cannot be reused). Login returns `{ mfaRequired, mfaToken }` (HMAC-signed, 5 min, grants nothing) and `POST /v1/auth/login/mfa` accepts a TOTP code or a recovery code and then creates the session as usual. `POST /v1/me/mfa/setup|enable|disable|recovery-codes`, `GET /v1/me/mfa`. Ten single-use recovery codes, shown once. Turning off and regenerating codes need the password. Console: Security page.
- **Unknown routes.** Browser page requests to unknown addresses redirect to `/console/`; the console shows the dashboard when signed in and the sign-in page when signed out. `/v1/*` keeps the JSON 404. A signed-out visit to a protected console route shows sign-in and returns to that route afterwards (the URL is kept); a signed-in visit with `?mode=signup` has the query stripped.

### Security properties
- Emailed tokens and recovery codes are stored as SHA-256 only; the TOTP secret is sealed (AES-256-GCM) with the KEK.
- Rate limits are the existing Postgres fixed-window throttle (`recoveryPerIp`, `recoveryPerAccount`, `mfaPerAccount` added next to the login ones), shared across replicas.
- Spending a token goes through one new reviewed `SECURITY DEFINER` function, `credence.consume_user_token` (conditional UPDATE, race-safe); new tables have RLS owned by the user.
- New audit actions on the hash chain: `email.verification_sent`, `email.verified`, `password.reset_requested`, `password.reset`, `mfa.enabled`, `mfa.disabled`, `mfa.recovery_used`, `mfa.recovery_regenerated`, `auth.mfa_failed`.
- CSRF: the new endpoints take a Bearer token or a one-time secret in the body, never cookies; the only cookie endpoint (refresh) keeps its `x-csrf` header and SameSite=Strict.
- Mail is a dev mailer: logged to the server console and kept in an in-memory outbox; nothing is ever sent. `PUBLIC_URL` sets the base of emailed links (defaults to `CREDENCE_ISSUER`).

## Intentionally not applicable (and why)
- **Onboarding (section 5), launch checklist, starter kit, templates, projects, deployments, files, notifications, messages/inbox, user profile with connected accounts, analytics beyond the existing gateway page (sections 6 and 7).** Credence is an operator console for an identity service, not an end-user product. The dashboard (Overview), Members, API keys, Sessions, Audit log, Gateway and Signing keys pages already cover what it has.
- **Billing and subscription, payment cards, invoices (section 8).** Out of scope by owner decision. Plans exist only as the org's quota tier (`org.plan`); Pricing says there is no checkout.
- **Account settings, help and support, support tickets (section 8).** Out of scope; Contact is a `mailto:` link and Docs is a static page.
- **Change password while signed in, account deactivation and deletion (section 9).** Not requested in the reduced scope. Password reset covers recovery; `users.disabled_at` stays an admin-side switch.
- **OAuth.** Not configured.
- **Emailed 6-digit login codes.** Not built; the second factor is the authenticator app or a recovery code.
- **Rules: unfinished onboarding redirect.** No onboarding. **"API keys need a verified email"** is not enforced: it would break the existing key tests and API behaviour, and verification state is available (`emailVerified`) if the owner wants the gate later. **"Logged-in user opening login or signup goes to the dashboard"** holds because login and sign-up live at `/console/`, which shows the dashboard when signed in.

## Running the tests locally
```
npm run pg:up                       # throwaway Postgres on a unix socket; prints the exports below
export CREDENCE_TEST_PGHOST=<socket dir> CREDENCE_TEST_PGPORT=<port> CREDENCE_TEST_DB=credence_test
npm test                            # 119 tests; new ones are in tests/account-flow.test.ts
npm run typecheck && npm run build
npm run pg:down
```
The suite drops and recreates `CREDENCE_TEST_DB` itself. Existing tests (audit chain tamper detection, RLS, timing, refresh rotation) are unchanged except two lists that deliberately grew: the throttle config in `tests/auth.test.ts` and the reviewed `SECURITY DEFINER` function list in `tests/rls.test.ts`.

## Known gaps
- Forgot-password timing: an unknown address skips the database writes a known one does; the endpoint is rate limited per IP and per address, which bounds enumeration by timing.
- The 2FA setup page shows the secret and the `otpauth://` URI as text (no QR code, to avoid a dependency).
- Rate limits live in Postgres (the existing throttle), not in process memory.
