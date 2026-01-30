<!-- senior-loop -->
# Credence
Two services (Credence and Portico) on one Postgres, focused on authentication, tenant isolation and stolen or forged credentials.

## Stack
React, Vite, Fastify, PostgreSQL (`pg`), TypeScript, Zod, Vitest

## Run locally
```bash
npm install
npm run migrate
npm run dev
```

## Check your work
```bash
npm test
npm run typecheck
```
Check which database the tests use before running them, and never point them at data you want to keep.

## Layout
- `bench/`
- `config/`
- `db/`
- `scripts/`
- `src/`: credence, portico, shared, upstream
- `tests/`: helpers
- `web/src/`

## Rules
- Before writing code, explain your plan in plain English and wait for my OK.
- Make small changes: one slice a user can do end to end, readable in about two minutes.
- Never delete or rewrite files I did not mention.
- No new libraries, and no changes to stored data shapes, without asking.
- If the same bug survives two fixes, stop and tell me what you learned so I can restart clean.
- In your summary, point me to every changed line that touches money, deletes or reshapes data, controls access, or sends data outside the app.

## Done means
Tests and typecheck pass where the project has them, and I have opened the page and seen it work.
