-- Grants, row-level security, the audit chain, and the only cross-tenant paths (SECURITY DEFINER).
--
-- Lesson from 12_Latch: Latch's policies say `current_setting('app.bypass_rls') = 'on' OR ...`.
-- Any session may set a custom GUC, so one injected set_config() call would disable RLS. Here there
-- is no bypass switch. Runtime roles are not owners and are NOBYPASSRLS; RLS is enabled but not
-- FORCEd, so only the owner (migrations and the definer functions below) sees across tenants.

------------------------------------------------------------------------------------------------
-- Tenant context. Set per transaction with set_config(..., true) so pooled connections never
-- carry one request's context into the next (Latch's SET LOCAL pattern).
CREATE FUNCTION credence.ctx_user() RETURNS uuid LANGUAGE sql STABLE AS
  $$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;
CREATE FUNCTION credence.ctx_org() RETURNS uuid LANGUAGE sql STABLE AS
  $$ SELECT NULLIF(current_setting('app.org_id', true), '')::uuid $$;

------------------------------------------------------------------------------------------------
-- Grants. Default deny: PUBLIC gets nothing, then each runtime role gets exactly what it uses.
REVOKE ALL ON ALL TABLES IN SCHEMA credence, portico FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA credence, portico FROM PUBLIC;
GRANT USAGE ON SCHEMA credence TO credence_app, portico_app;
GRANT USAGE ON SCHEMA portico TO portico_app, credence_app;
GRANT EXECUTE ON FUNCTION credence.ctx_user(), credence.ctx_org() TO credence_app, portico_app;

GRANT SELECT, INSERT, UPDATE ON credence.users TO credence_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON credence.orgs, credence.memberships TO credence_app;
GRANT SELECT, INSERT, UPDATE ON credence.sessions, credence.refresh_tokens, credence.api_keys TO credence_app;
GRANT SELECT ON credence.audit_log, credence.audit_heads TO credence_app;        -- no INSERT/UPDATE/DELETE
GRANT SELECT, INSERT, UPDATE ON credence.signing_keys TO credence_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON credence.auth_throttle TO credence_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON portico.rate_buckets TO portico_app;
GRANT SELECT ON portico.quota_counters TO portico_app, credence_app;            -- writes only via admit()
GRANT SELECT, INSERT ON portico.access_log TO portico_app;
GRANT SELECT ON portico.access_log TO credence_app;
GRANT USAGE ON SEQUENCE portico.access_log_id_seq TO portico_app;

------------------------------------------------------------------------------------------------
-- Row-level security on every table that holds tenant or user data.
ALTER TABLE credence.users          ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.orgs           ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.memberships    ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.sessions       ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.api_keys       ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.audit_log      ENABLE ROW LEVEL SECURITY;
ALTER TABLE credence.audit_heads    ENABLE ROW LEVEL SECURITY;
ALTER TABLE portico.quota_counters  ENABLE ROW LEVEL SECURITY;
ALTER TABLE portico.access_log      ENABLE ROW LEVEL SECURITY;

-- users: yourself, or members of the org in context (to list names). Insert only your own row.
CREATE POLICY users_select ON credence.users FOR SELECT USING (
  id = credence.ctx_user()
  OR EXISTS (SELECT 1 FROM credence.memberships m WHERE m.user_id = users.id AND m.org_id = credence.ctx_org())
);
CREATE POLICY users_insert ON credence.users FOR INSERT WITH CHECK (id = credence.ctx_user());
CREATE POLICY users_update ON credence.users FOR UPDATE USING (id = credence.ctx_user()) WITH CHECK (id = credence.ctx_user());

-- orgs: the org in context, or any org you belong to (for the org switcher).
CREATE POLICY orgs_select ON credence.orgs FOR SELECT USING (
  id = credence.ctx_org()
  OR id IN (SELECT m.org_id FROM credence.memberships m WHERE m.user_id = credence.ctx_user())
);
CREATE POLICY orgs_write ON credence.orgs FOR INSERT WITH CHECK (id = credence.ctx_org());
CREATE POLICY orgs_update ON credence.orgs FOR UPDATE USING (id = credence.ctx_org()) WITH CHECK (id = credence.ctx_org());
CREATE POLICY orgs_delete ON credence.orgs FOR DELETE USING (id = credence.ctx_org());

-- memberships: rows of the org in context, plus your own memberships elsewhere (read-only).
CREATE POLICY memberships_select ON credence.memberships FOR SELECT USING (
  org_id = credence.ctx_org() OR user_id = credence.ctx_user()
);
CREATE POLICY memberships_insert ON credence.memberships FOR INSERT WITH CHECK (org_id = credence.ctx_org());
CREATE POLICY memberships_update ON credence.memberships FOR UPDATE USING (org_id = credence.ctx_org()) WITH CHECK (org_id = credence.ctx_org());
CREATE POLICY memberships_delete ON credence.memberships FOR DELETE USING (org_id = credence.ctx_org());

-- sessions and refresh tokens belong to a user.
CREATE POLICY sessions_owner ON credence.sessions FOR ALL
  USING (user_id = credence.ctx_user()) WITH CHECK (user_id = credence.ctx_user());
CREATE POLICY refresh_owner ON credence.refresh_tokens FOR ALL
  USING (user_id = credence.ctx_user()) WITH CHECK (user_id = credence.ctx_user());

-- api keys belong to an org.
CREATE POLICY api_keys_org ON credence.api_keys FOR ALL
  USING (org_id = credence.ctx_org()) WITH CHECK (org_id = credence.ctx_org());

-- audit: org chains to the org in context; personal chains to their user. Read-only for the app.
CREATE POLICY audit_log_read ON credence.audit_log FOR SELECT USING (
  (org_id IS NOT NULL AND org_id = credence.ctx_org())
  OR (org_id IS NULL AND user_id IS NOT NULL AND user_id = credence.ctx_user())
);
CREATE POLICY audit_heads_read ON credence.audit_heads FOR SELECT USING (
  (org_id IS NOT NULL AND org_id = credence.ctx_org())
  OR (org_id IS NULL AND user_id IS NOT NULL AND user_id = credence.ctx_user())
);

CREATE POLICY quota_org ON portico.quota_counters FOR SELECT USING (org_id = credence.ctx_org());
CREATE POLICY access_log_read ON portico.access_log FOR SELECT USING (org_id = credence.ctx_org());
-- The gateway writes log rows for every tenant; reading them back is tenant-scoped.
CREATE POLICY access_log_insert ON portico.access_log FOR INSERT TO portico_app WITH CHECK (true);

------------------------------------------------------------------------------------------------
-- Audit log: append-only (INV-9). The runtime role has no write grant at all; this trigger also
-- stops the owner, who would have to disable it first (which the tamper test does on purpose).
CREATE FUNCTION credence.audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON credence.audit_log
  FOR EACH ROW EXECUTE FUNCTION credence.audit_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON credence.audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION credence.audit_immutable();

-- Canonical encoding of one field: '<octets>:<value>;' or '~;' for NULL. Unambiguous, and easy to
-- reproduce byte for byte in the independent TypeScript verifier (src/credence/audit.ts).
CREATE FUNCTION credence.audit_field(v text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN v IS NULL THEN '~;' ELSE octet_length(v)::text || ':' || v || ';' END
$$;

CREATE FUNCTION credence.audit_append(
  p_org uuid, p_user uuid, p_actor_user uuid, p_actor_key uuid, p_action text, p_target text,
  p_ip text, p_request_id text, p_metadata jsonb
) RETURNS TABLE (chain text, seq bigint, hash bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
#variable_conflict use_column
DECLARE
  v_chain text;
  v_seq bigint;
  v_prev bytea;
  v_ts timestamptz := date_trunc('milliseconds', clock_timestamp());
  v_meta jsonb := COALESCE(p_metadata, '{}'::jsonb);
  v_hash bytea;
BEGIN
  IF p_action IS NULL OR p_action !~ '^[a-z_]+(\.[a-z_]+)+$' THEN
    RAISE EXCEPTION 'invalid audit action %', p_action;
  END IF;
  v_chain := CASE WHEN p_org IS NOT NULL THEN 'org:' || p_org
                  WHEN p_user IS NOT NULL THEN 'user:' || p_user
                  ELSE 'system' END;
  INSERT INTO credence.audit_heads AS h (chain, org_id, user_id, seq, hash)
    VALUES (v_chain, p_org, CASE WHEN p_org IS NULL THEN p_user END, 0, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea)
    ON CONFLICT ON CONSTRAINT audit_heads_pkey DO NOTHING;
  -- Row lock serializes appends per chain, so seq is gap-free and each row links to the last.
  SELECT h.seq, h.hash INTO v_seq, v_prev FROM credence.audit_heads h WHERE h.chain = v_chain FOR UPDATE;
  v_seq := v_seq + 1;
  v_hash := sha256(convert_to(
      credence.audit_field(v_chain) || credence.audit_field(v_seq::text)
    || credence.audit_field(((extract(epoch FROM v_ts) * 1000)::bigint)::text)
    || credence.audit_field(p_org::text) || credence.audit_field((CASE WHEN p_org IS NULL THEN p_user END)::text)
    || credence.audit_field(p_actor_user::text) || credence.audit_field(p_actor_key::text)
    || credence.audit_field(p_action) || credence.audit_field(p_target) || credence.audit_field(p_ip)
    || credence.audit_field(p_request_id) || credence.audit_field(v_meta::text), 'UTF8') || v_prev);
  INSERT INTO credence.audit_log (chain, seq, org_id, user_id, actor_user_id, actor_key_id, action, target,
                                  ip, request_id, metadata, created_at, prev_hash, hash)
    VALUES (v_chain, v_seq, p_org, CASE WHEN p_org IS NULL THEN p_user END, p_actor_user, p_actor_key, p_action,
            p_target, p_ip, p_request_id, v_meta, v_ts, v_prev, v_hash);
  UPDATE credence.audit_heads h SET seq = v_seq, hash = v_hash WHERE h.chain = v_chain;
  RETURN QUERY SELECT v_chain, v_seq, v_hash;
END $$;

------------------------------------------------------------------------------------------------
-- The complete list of cross-tenant paths. Each is SECURITY DEFINER (runs as the owner, which RLS
-- does not restrict), pins search_path, and returns only the columns its caller needs.
-- tests/rls.test.ts asserts this list is exactly what exists, so adding one is a reviewed change.

-- Login: the user is unknown until the password is checked.
CREATE FUNCTION credence.user_for_login(p_email text)
RETURNS TABLE (id uuid, password_hash text, disabled boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  SELECT u.id, u.password_hash, u.disabled_at IS NOT NULL FROM credence.users u WHERE u.email = lower(p_email)
$$;

-- Adding an existing user to an org by email (caller must hold members:manage, checked in app).
CREATE FUNCTION credence.user_id_by_email(p_email text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  SELECT u.id FROM credence.users u WHERE u.email = lower(p_email)
$$;

-- Refresh: the caller holds only the token.
CREATE FUNCTION credence.refresh_lookup(p_hash bytea)
RETURNS TABLE (id uuid, session_id uuid, user_id uuid, used_at timestamptz, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  SELECT r.id, r.session_id, r.user_id, r.used_at, r.expires_at FROM credence.refresh_tokens r WHERE r.token_hash = p_hash
$$;

-- Gateway: API key by public prefix. Returns the digest for the caller's constant-time compare.
CREATE FUNCTION credence.lookup_api_key(p_prefix text)
RETURNS TABLE (id uuid, org_id uuid, secret_hash bytea, scopes text[], expires_at timestamptz,
               revoked_at timestamptz, rate_per_sec real, burst integer, daily_quota integer,
               org_plan text, org_daily_quota integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  SELECT k.id, k.org_id, k.secret_hash, k.scopes, k.expires_at, k.revoked_at, k.rate_per_sec, k.burst,
         k.daily_quota, o.plan, o.api_daily_quota
  FROM credence.api_keys k JOIN credence.orgs o ON o.id = k.org_id
  WHERE k.prefix = p_prefix
$$;

-- Gateway: is this JWT's session still live? (INV-4: checked on every request, never cached.)
CREATE FUNCTION credence.session_status(p_sid uuid)
RETURNS TABLE (user_id uuid, live boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  SELECT s.user_id, (s.revoked_at IS NULL AND s.expires_at > now() AND u.disabled_at IS NULL)
  FROM credence.sessions s JOIN credence.users u ON u.id = s.user_id WHERE s.id = p_sid
$$;

-- Gateway: current role of a user in an org (JWT routes with minRole; usage page), plus plan.
CREATE FUNCTION credence.member_role(p_user uuid, p_org uuid)
RETURNS TABLE (role text, org_plan text, org_daily_quota integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  SELECT m.role, o.plan, o.api_daily_quota FROM credence.memberships m JOIN credence.orgs o ON o.id = m.org_id
  WHERE m.user_id = p_user AND m.org_id = p_org
$$;

-- Gateway: record last use of keys in one batched write per flush instead of one per request.
CREATE FUNCTION credence.touch_api_keys(p_ids uuid[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, credence AS $$
  UPDATE credence.api_keys SET last_used_at = now() WHERE id = ANY (p_ids)
$$;

-- Quotas (INV-11). Locks the key counter then the org counter (fixed order, so no deadlock between
-- keys of one org), checks both, then increments both or neither.
CREATE FUNCTION portico.admit(p_org uuid, p_key uuid, p_key_limit integer, p_org_limit integer)
RETURNS TABLE (allowed boolean, reason text, key_used integer, org_used integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, portico AS $$
DECLARE
  v_period date := (now() AT TIME ZONE 'UTC')::date;
  v_key_used integer;
  v_org_used integer;
BEGIN
  IF p_key IS NOT NULL THEN
    INSERT INTO portico.quota_counters (subject, period, org_id, used) VALUES ('key:' || p_key, v_period, p_org, 0)
      ON CONFLICT DO NOTHING;
    SELECT q.used INTO v_key_used FROM portico.quota_counters q WHERE q.subject = 'key:' || p_key AND q.period = v_period FOR UPDATE;
  END IF;
  INSERT INTO portico.quota_counters (subject, period, org_id, used) VALUES ('org:' || p_org, v_period, p_org, 0)
    ON CONFLICT DO NOTHING;
  SELECT q.used INTO v_org_used FROM portico.quota_counters q WHERE q.subject = 'org:' || p_org AND q.period = v_period FOR UPDATE;

  IF p_key IS NOT NULL AND p_key_limit IS NOT NULL AND v_key_used >= p_key_limit THEN
    RETURN QUERY SELECT false, 'key_quota'::text, v_key_used, v_org_used; RETURN;
  END IF;
  IF p_org_limit IS NOT NULL AND v_org_used >= p_org_limit THEN
    RETURN QUERY SELECT false, 'org_quota'::text, v_key_used, v_org_used; RETURN;
  END IF;

  IF p_key IS NOT NULL THEN
    UPDATE portico.quota_counters q SET used = q.used + 1 WHERE q.subject = 'key:' || p_key AND q.period = v_period;
    v_key_used := v_key_used + 1;
  END IF;
  UPDATE portico.quota_counters q SET used = q.used + 1 WHERE q.subject = 'org:' || p_org AND q.period = v_period;
  RETURN QUERY SELECT true, NULL::text, v_key_used, v_org_used + 1;
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA credence, portico FROM PUBLIC;
GRANT EXECUTE ON FUNCTION credence.ctx_user(), credence.ctx_org() TO credence_app, portico_app;
GRANT EXECUTE ON FUNCTION credence.audit_append(uuid, uuid, uuid, uuid, text, text, text, text, jsonb) TO credence_app;
GRANT EXECUTE ON FUNCTION credence.user_for_login(text), credence.user_id_by_email(text),
                          credence.refresh_lookup(bytea) TO credence_app;
GRANT EXECUTE ON FUNCTION credence.lookup_api_key(text), credence.session_status(uuid),
                          credence.member_role(uuid, uuid), credence.touch_api_keys(uuid[]),
                          portico.admit(uuid, uuid, integer, integer) TO portico_app;
-- Credence verifies its own access tokens' sessions the same way the gateway does.
GRANT EXECUTE ON FUNCTION credence.session_status(uuid) TO credence_app;
