import { buildEcho } from "./echo.js";

const secret = process.env.GATEWAY_SIGNING_SECRET;
if (!secret || secret.length < 32) throw new Error("GATEWAY_SIGNING_SECRET (≥32 chars) is required");
const app = buildEcho({ gatewaySecret: secret });
await app.listen({ port: Number(process.env.PORT ?? 8402), host: process.env.HOST ?? "127.0.0.1" });
