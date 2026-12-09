import { buildPortico } from "./app.js";
import { configFromEnv } from "./config.js";

const { app, close } = await buildPortico(configFromEnv());
await app.listen({ port: Number(process.env.PORT ?? 8400), host: process.env.HOST ?? "127.0.0.1" });
for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.once(sig, () => void close().finally(() => process.exit(0)));
}
