-- Identity flows: email verification, password reset, TOTP two-factor with recovery codes.
-- Additive only: new columns and tables. Secrets are hashed (tokens, recovery codes) or sealed
-- with the KEK (TOTP secret) at rest. Runs as credence_owner.

ALTER TABLE credence.users
  ADD COLUMN email_verified_at timestamptz,
  ADD COLUMN totp_secret       bytea,        -- AES-256-GCM sealed; set at setup, active once totp_enabled_at is set
  ADD COLUMN totp_enabled_at   timestamptz,
  ADD COLUMN totp_last_step    bigint;       -- last accepted 30 s step: a code cannot be replayed

-- One-time emailed tokens. Only the SHA-256 is stored.
CREATE TABLE credence.user_tokens (
  id         uuid PRIMARY KEY,
  user_id    uuid NOT NULL REFERENCES credence.users (id) ON DELETE CASCADE,
  kind       text NOT NULL CHECK (kind IN ('verify_email', 'reset_password')),
  token_hash bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX user_tokens_user_idx ON credence.user_tokens (user_id, kind);

CREATE TABLE credence.recovery_codes (
  id         uuid PRIMARY KEY,
  user_id    uuid NOT NULL REFERENCES credence.users (id) ON DELETE CASCADE,
  code_hash  bytea NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, code_hash)
);

GRANT SELECT, INSERT, UPDATE ON credence.user_tokens TO credence_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON credence.recovery_codes TO credence_app;

ALTER TABLE credence.user_tokens    ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY user_tokens_owner ON credence.user_tokens FOR ALL
  USING (user_id = credence.ctx_user()) WITH CHECK (user_id = credence.ctx_user());
CREATE POLICY recovery_codes_owner ON credence.recovery_codes FOR ALL
  USING (user_id = credence.ctx_user()) WITH CHECK (user_id = credence.ctx_user());

-- The caller of verify/reset holds only the token, so spending it is the one cross-user path.
-- A conditional UPDATE is the arbiter: of N concurrent presenters exactly one gets a row.
CREATE FUNCTION credence.consume_user_token(p_hash bytea, p_kind text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  UPDATE credence.user_tokens SET used_at = now()
  WHERE token_hash = p_hash AND kind = p_kind AND used_at IS NULL AND expires_at > now()
  RETURNING user_id
$$;
REVOKE ALL ON FUNCTION credence.consume_user_token(bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION credence.consume_user_token(bytea, text) TO credence_app;
