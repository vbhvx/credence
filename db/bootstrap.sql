-- Run once per database as a superuser (or a role with CREATEROLE). Creates the three roles and
-- the two schemas. Nothing here grants BYPASSRLS or SUPERUSER to anything the application uses.
--
--   credence_owner  owns every table and the SECURITY DEFINER functions; used only for migrations.
--   credence_app    Credence runtime. NOSUPERUSER NOBYPASSRLS, not an owner, so RLS always applies.
--   portico_app     Portico runtime. NOSUPERUSER NOBYPASSRLS. No table access to credence.*: it can
--                   only EXECUTE a fixed list of definer functions there.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['credence_owner', 'credence_app', 'portico_app'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION', r);
    END IF;
  END LOOP;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO credence_owner, credence_app, portico_app', current_database());
  EXECUTE format('REVOKE CREATE ON DATABASE %I FROM PUBLIC', current_database());
END $$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS credence AUTHORIZATION credence_owner;
CREATE SCHEMA IF NOT EXISTS portico AUTHORIZATION credence_owner;
