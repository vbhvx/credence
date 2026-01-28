/**
 * Migrations. Two connections with two different privileges:
 *   ADMIN_DATABASE_URL (optional, superuser): runs db/bootstrap.sql once (roles + schemas).
 *   OWNER_DATABASE_URL (credence_owner): applies db/migrations/*.sql in order, each in a transaction.
 * The runtime roles never run DDL, and migrations are a release step, not app startup (Latch's rule).
 */
import { readdir, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import pg from "pg";

const here = path.dirname(fileURLToPath(import.meta.url));

export async function bootstrap(adminUrl: string): Promise<void> {
  const client = new pg.Client({ connectionString: adminUrl });
  await client.connect();
  try {
    await client.query(await readFile(path.join(here, "bootstrap.sql"), "utf8"));
  } finally {
    await client.end();
  }
}

export async function migrate(ownerUrl: string): Promise<string[]> {
  const client = new pg.Client({ connectionString: ownerUrl });
  await client.connect();
  const applied: string[] = [];
  try {
    const exists = await client.query(`SELECT to_regclass('credence.schema_migrations') AS t`);
    const done = new Set<string>();
    if (exists.rows[0].t) {
      for (const r of (await client.query(`SELECT name FROM credence.schema_migrations`)).rows) done.add(r.name);
    }
    const files = (await readdir(path.join(here, "migrations"))).filter((f) => f.endsWith(".sql")).sort();
    for (const f of files) {
      if (done.has(f)) continue;
      const sql = await readFile(path.join(here, "migrations", f), "utf8");
      await client.query("BEGIN");
      try {
        await client.query(sql);
        await client.query(`INSERT INTO credence.schema_migrations (name) VALUES ($1)`, [f]);
        await client.query("COMMIT");
        applied.push(f);
      } catch (err) {
        await client.query("ROLLBACK");
        throw new Error(`migration ${f} failed: ${(err as Error).message}`);
      }
    }
  } finally {
    await client.end();
  }
  return applied;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const admin = process.env.ADMIN_DATABASE_URL;
  const owner = process.env.OWNER_DATABASE_URL;
  if (!owner) {
    console.error("OWNER_DATABASE_URL is required (connects as credence_owner)");
    process.exit(1);
  }
  if (admin) await bootstrap(admin);
  const applied = await migrate(owner);
  console.log(applied.length ? `applied: ${applied.join(", ")}` : "up to date");
}
