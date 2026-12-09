import pg from "pg";
import { bootstrap, migrate } from "../../db/migrate.js";
import { TEST_DB, url } from "./env.js";

export default async function setup(): Promise<void> {
  const admin = new pg.Client({ connectionString: url("postgres", "postgres") });
  await admin.connect();
  await admin.query(`DROP DATABASE IF EXISTS ${TEST_DB} WITH (FORCE)`);
  await admin.query(`CREATE DATABASE ${TEST_DB}`);
  await admin.end();
  await bootstrap(url("postgres"));
  await migrate(url("credence_owner"));
}
