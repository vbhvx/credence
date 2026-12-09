import { configFromEnv } from "./config.js";
import { buildCredence } from "./app.js";

const cfg = configFromEnv();
const { app, close } = await buildCredence(cfg);
const port = Number(process.env.PORT ?? 8401);
await app.listen({ port, host: process.env.HOST ?? "127.0.0.1" });

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.once(sig, () => {
    void close().finally(() => process.exit(0));
  });
}
