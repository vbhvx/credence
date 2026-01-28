import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

export interface ThrottleRule {
  name: string;
  limit: number;
  windowSeconds: number;
}

export interface CredenceConfig {
  databaseUrl: string;
  kek: Buffer;
  issuer: string;
  audience: string[];
  /** The audience this service itself requires on access tokens. */
  selfAudience: string;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
  sessionTtlSeconds: number;
  cookieSecure: boolean;
  /** Shared with Portico; lets Credence trust x-portico-client-ip only when signed. */
  gatewaySecret: string | null;
  throttle: { loginPerIp: ThrottleRule; loginPerAccount: ThrottleRule; signupPerIp: ThrottleRule; recoveryPerIp: ThrottleRule; recoveryPerAccount: ThrottleRule; mfaPerAccount: ThrottleRule };
  /** Public base URL used in emailed links (the console lives at /console). */
  publicUrl: string;
  landingDir: string;
  consoleDir: string;
}

const Env = z.object({
  DATABASE_URL: z.string().min(1),
  CREDENCE_KEK: z.string().regex(/^[0-9a-f]{64}$/i, "CREDENCE_KEK must be 32 bytes of hex"),
  CREDENCE_ISSUER: z.string().url().default("http://127.0.0.1:8401"),
  ACCESS_TTL_SECONDS: z.coerce.number().int().min(30).max(3600).default(300),
  REFRESH_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(14),
  SESSION_TTL_DAYS: z.coerce.number().int().min(1).max(365).default(30),
  COOKIE_SECURE: z.enum(["true", "false"]).default("true"),
  GATEWAY_SIGNING_SECRET: z.string().min(32).optional(),
  PUBLIC_URL: z.string().url().optional(),
  NODE_ENV: z.string().default("development"),
});

export function configFromEnv(env = process.env): CredenceConfig {
  const e = Env.parse(env);
  if (e.NODE_ENV === "production" && e.COOKIE_SECURE !== "true") throw new Error("COOKIE_SECURE must be true in production");
  return {
    databaseUrl: e.DATABASE_URL,
    kek: Buffer.from(e.CREDENCE_KEK, "hex"),
    issuer: e.CREDENCE_ISSUER,
    audience: ["credence", "portico"],
    selfAudience: "credence",
    accessTtlSeconds: e.ACCESS_TTL_SECONDS,
    refreshTtlSeconds: e.REFRESH_TTL_DAYS * 86400,
    sessionTtlSeconds: e.SESSION_TTL_DAYS * 86400,
    cookieSecure: e.COOKIE_SECURE === "true",
    gatewaySecret: e.GATEWAY_SIGNING_SECRET ?? null,
    throttle: defaultThrottle(),
    publicUrl: e.PUBLIC_URL ?? e.CREDENCE_ISSUER,
    landingDir: path.join(root, "public/landing"),
    consoleDir: path.join(root, "web/dist"),
  };
}

export function defaultThrottle(): CredenceConfig["throttle"] {
  return {
    loginPerIp: { name: "login:ip", limit: 30, windowSeconds: 60 },
    // Slows credential stuffing against one account from rotating IPs.
    loginPerAccount: { name: "login:account", limit: 10, windowSeconds: 15 * 60 },
    signupPerIp: { name: "signup:ip", limit: 10, windowSeconds: 60 * 60 },
    // Forgot-password and resend-verification: bounded per IP and per address (no mail bombing).
    recoveryPerIp: { name: "recovery:ip", limit: 20, windowSeconds: 60 * 60 },
    recoveryPerAccount: { name: "recovery:account", limit: 5, windowSeconds: 60 * 60 },
    // Second-factor guesses per account: 6 digits must not be brute-forceable.
    mfaPerAccount: { name: "mfa:account", limit: 8, windowSeconds: 15 * 60 },
  };
}
