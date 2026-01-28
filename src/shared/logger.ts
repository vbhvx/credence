import type { FastifyServerOptions } from "fastify";

/** Structured JSON logs with secrets redacted. Level from LOG_LEVEL (tests: silent). */
export function loggerOptions(name: string): FastifyServerOptions["logger"] {
  const level = process.env.LOG_LEVEL ?? (process.env.VITEST ? "silent" : "info");
  return {
    level,
    name,
    redact: {
      paths: [
        "req.headers.authorization",
        "req.headers.cookie",
        "req.headers[\"x-api-key\"]",
        "res.headers[\"set-cookie\"]",
        "*.password",
        "*.refreshToken",
      ],
      censor: "[redacted]",
    },
  };
}
