/**
 * Owner: A
 * Central configuration. Document the chosen Argon2id parameters in the report (PDF §4).
 */

export interface Argon2Config {
  type: "argon2id";
  memoryCost: number;
  timeCost: number;
  parallelism: number;
}

export interface LoginRateLimitConfig {
  max: number;
  /** Fastify rate-limit window in milliseconds. */
  timeWindow: number;
}

export interface ServerConfig {
  port: number;
  host: string;
  databasePath: string;
  argon2: Argon2Config;
  sessionTtlSeconds: number;
  sessionCookie: {
    name: string;
    httpOnly: true;
    sameSite: "strict";
    secure: boolean;
  };
  loginRateLimit: LoginRateLimitConfig;
}

function positiveIntegerEnv(name: string, fallback: number): number {
  const rawValue = process.env[name];
  if (rawValue === undefined || rawValue.trim() === "") {
    return fallback;
  }

  const value = Number(rawValue);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer`);
  }
  return value;
}

const port = positiveIntegerEnv("PORT", 3000);
if (port > 65535) {
  throw new Error("PORT must be between 1 and 65535");
}

export const config = {
  port,
  host: process.env.HOST ?? "127.0.0.1",
  databasePath: process.env.DB_PATH ?? "data/securechat.db",

  // Initial OWASP-style baseline; benchmark on the target server and document the final choice.
  argon2: {
    type: "argon2id",
    memoryCost: positiveIntegerEnv("ARGON2_MEMORY_COST_KIB", 19456), // KiB
    timeCost: positiveIntegerEnv("ARGON2_TIME_COST", 2),
    parallelism: positiveIntegerEnv("ARGON2_PARALLELISM", 1),
  },

  // TODO: confirm lifetime and cookie policy with the team/deployment environment.
  sessionTtlSeconds: positiveIntegerEnv("SESSION_TTL_SECONDS", 60 * 60 * 8),
  sessionCookie: {
    name: process.env.SESSION_COOKIE_NAME ?? "securechat_session",
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
  },

  // TODO: tune limits after considering shared IPs and the deployment's abuse controls.
  loginRateLimit: {
    max: positiveIntegerEnv("LOGIN_RATE_LIMIT_MAX", 5),
    timeWindow: positiveIntegerEnv("LOGIN_RATE_LIMIT_WINDOW_MS", 60_000),
  },
} as const satisfies ServerConfig;
