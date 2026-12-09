-- Tables for Credence (identity) and Portico (gateway). Runs as credence_owner.
-- Constraints encode invariants where the database can hold them (see docs/BLUEPRINT.md §3).

CREATE TABLE credence.users (
  id                uuid PRIMARY KEY,
  email             text NOT NULL CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
  name              text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  -- INV-1: only Argon2id PHC strings can be stored. A bcrypt or plaintext value is rejected here.
  password_hash     text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
  is_platform_admin boolean NOT NULL DEFAULT false,
  created_at        timestamptz NOT NULL DEFAULT now(),
  disabled_at       timestamptz
);
CREATE UNIQUE INDEX users_email_uq ON credence.users (email);

CREATE TABLE credence.orgs (
  id              uuid PRIMARY KEY,
  name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  slug            text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  -- Enclave plans (7_Fellow src/server/usage/plans.ts): quotas live in code, the row stores the plan.
  plan            text NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'enterprise')),
  api_daily_quota integer CHECK (api_daily_quota >= 0), -- per-org override; NULL = plan default
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE credence.memberships (
  org_id     uuid NOT NULL REFERENCES credence.orgs (id) ON DELETE CASCADE,
  user_id    uuid NOT NULL REFERENCES credence.users (id) ON DELETE CASCADE,
  role       text NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer', 'guest')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX memberships_user_idx ON credence.memberships (user_id);

CREATE TABLE credence.sessions (
  id            uuid PRIMARY KEY,
  user_id       uuid NOT NULL REFERENCES credence.users (id) ON DELETE CASCADE,
  active_org_id uuid REFERENCES credence.orgs (id) ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  revoke_reason text,
  ip            text,
  user_agent    text CHECK (length(user_agent) <= 512)
);
CREATE INDEX sessions_user_idx ON credence.sessions (user_id, created_at DESC);

-- One refresh-token family per session. token_hash = SHA-256(token); the token itself is never stored.
CREATE TABLE credence.refresh_tokens (
  id         uuid PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES credence.sessions (id) ON DELETE CASCADE,
  user_id    uuid NOT NULL REFERENCES credence.users (id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  parent_id  uuid REFERENCES credence.refresh_tokens (id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz
);
CREATE INDEX refresh_tokens_session_idx ON credence.refresh_tokens (session_id);

CREATE TABLE credence.api_keys (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES credence.orgs (id) ON DELETE CASCADE,
  prefix       text NOT NULL UNIQUE CHECK (prefix ~ '^[a-z0-9]{12}$'),
  secret_hash  bytea NOT NULL CHECK (octet_length(secret_hash) = 32),
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  scopes       text[] NOT NULL DEFAULT '{}' CHECK (cardinality(scopes) <= 20),
  created_by   uuid REFERENCES credence.users (id) ON DELETE SET NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz,
  revoked_at   timestamptz,
  last_used_at timestamptz,
  rate_per_sec real NOT NULL DEFAULT 10 CHECK (rate_per_sec > 0 AND rate_per_sec <= 10000),
  burst        integer NOT NULL DEFAULT 20 CHECK (burst BETWEEN 1 AND 100000),
  daily_quota  integer CHECK (daily_quota >= 0)
);
CREATE INDEX api_keys_org_idx ON credence.api_keys (org_id, created_at DESC);

-- Hash-chained audit log. One chain per org ('org:<id>'), per user for personal security events
-- ('user:<id>'), and 'system' for anonymous events. No FK on org_id/user_id: history outlives rows.
CREATE TABLE credence.audit_log (
  id            bigserial PRIMARY KEY,
  chain         text NOT NULL,
  seq           bigint NOT NULL CHECK (seq >= 1),
  org_id        uuid,
  user_id       uuid,
  actor_user_id uuid,
  actor_key_id  uuid,
  action        text NOT NULL,
  target        text,
  ip            text,
  request_id    text,
  metadata      jsonb NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL,
  prev_hash     bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  hash          bytea NOT NULL CHECK (octet_length(hash) = 32),
  UNIQUE (chain, seq)
);
CREATE INDEX audit_log_org_idx ON credence.audit_log (org_id, seq DESC) WHERE org_id IS NOT NULL;
CREATE INDEX audit_log_user_idx ON credence.audit_log (user_id, seq DESC) WHERE org_id IS NULL;
CREATE INDEX audit_log_request_idx ON credence.audit_log (request_id);

CREATE TABLE credence.audit_heads (
  chain   text PRIMARY KEY,
  org_id  uuid,
  user_id uuid,
  seq     bigint NOT NULL,
  hash    bytea NOT NULL
);

CREATE TABLE credence.signing_keys (
  kid             text PRIMARY KEY,
  alg             text NOT NULL CHECK (alg = 'ES256'),
  public_jwk      jsonb NOT NULL CHECK (NOT (public_jwk ? 'd')),
  private_jwk_enc bytea NOT NULL, -- AES-256-GCM(iv || tag || ciphertext) under CREDENCE_KEK
  status          text NOT NULL CHECK (status IN ('active', 'retiring', 'retired')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  retiring_at     timestamptz,
  retired_at      timestamptz
);
-- INV-14: exactly one active key at a time (at most one by index; "at least one" by the rotate txn).
CREATE UNIQUE INDEX signing_keys_one_active ON credence.signing_keys ((status)) WHERE status = 'active';

-- Login/signup throttling (fixed window, shared across replicas). key_hash = SHA-256(rule:identifier),
-- so neither IPs nor emails are stored in the clear here.
CREATE TABLE credence.auth_throttle (
  key_hash     bytea NOT NULL,
  window_start timestamptz NOT NULL,
  count        integer NOT NULL,
  PRIMARY KEY (key_hash, window_start)
);

CREATE TABLE credence.schema_migrations (
  name       text PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
);

------------------------------------------------------------------------------------------------
-- Portico

-- Token buckets: one row per key ('key:<uuid>') or JWT subject ('user:<uuid>').
CREATE TABLE portico.rate_buckets (
  bucket     text PRIMARY KEY,
  tokens     double precision NOT NULL,
  updated_at timestamptz NOT NULL
);

-- Daily quota counters. subject = 'key:<uuid>' or 'org:<uuid>'. INV-11: used never exceeds the
-- limit; the admit() function is the only writer.
CREATE TABLE portico.quota_counters (
  subject text NOT NULL,
  period  date NOT NULL,
  org_id  uuid NOT NULL,
  used    integer NOT NULL CHECK (used >= 0),
  PRIMARY KEY (subject, period)
);
CREATE INDEX quota_counters_org_idx ON portico.quota_counters (org_id, period);

CREATE TABLE portico.access_log (
  id         bigserial PRIMARY KEY,
  ts         timestamptz NOT NULL,
  request_id text NOT NULL,
  route_id   text,
  method     text NOT NULL,
  path       text NOT NULL,
  status     integer NOT NULL,
  latency_ms real NOT NULL,
  org_id     uuid,
  key_id     uuid,
  user_id    uuid,
  auth       text NOT NULL,
  decision   text NOT NULL,
  client_ip  text
);
CREATE INDEX access_log_org_idx ON portico.access_log (org_id, ts DESC);
CREATE INDEX access_log_request_idx ON portico.access_log (request_id);
