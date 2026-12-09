/**
 * Test database location. Point CREDENCE_TEST_PGHOST at the socket dir of a throwaway Postgres 16
 * (scripts/pg-local.sh prints it). Every runtime connection in tests logs in as the real
 * non-superuser roles; only setup uses the superuser.
 */
export const PGHOST = process.env.CREDENCE_TEST_PGHOST ?? "/tmp";
export const PGPORT = process.env.CREDENCE_TEST_PGPORT ?? "55502";
export const TEST_DB = process.env.CREDENCE_TEST_DB ?? "credence_test";

export function url(role: string, db = TEST_DB): string {
  return `postgres://${role}@/${db}?host=${encodeURIComponent(PGHOST)}&port=${PGPORT}`;
}

export const ADMIN_URL = url("postgres");
export const OWNER_URL = url("credence_owner");
export const APP_URL = url("credence_app");
export const PORTICO_URL = url("portico_app");
