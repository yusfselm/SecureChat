/**
 * Owner: A
 * Registration, login, logout and current-user routes.
 */
import fastifyCookie from "@fastify/cookie";
import fastifyRateLimit from "@fastify/rate-limit";
import { randomBytes } from "node:crypto";
import type { FastifyReply, FastifyPluginAsync } from "fastify";
import type {
  LoginRequest,
  LoginResponse,
  LogoutResponse,
  MeResponse,
  RegisterRequest,
  RegisterResponse,
} from "@securechat/protocol";
import { config } from "../config.ts";
import { getDatabase } from "../db/index.ts";
import { hashPassword, verifyPassword } from "./password.ts";
import { hashSessionToken, requireSession } from "../middleware/session.ts";

function isValidUsername(username: string): boolean {
  return username.length >= 3 && username.length <= 32
    && /^[a-zA-Z0-9_.-]+$/.test(username);
}

function isValidPassword(password: string): boolean {
  return password.length >= 12 && password.length <= 128;
}

export const registerAuthRoutes: FastifyPluginAsync = async (app) => {
  if (!app.hasRequestDecorator("cookies")) {
    await app.register(fastifyCookie);
  }
  if (!app.hasDecorator("createRateLimit")) {
    await app.register(fastifyRateLimit, {
      global: false,
    });
  }

  app.post<{ Body: RegisterRequest }>(
    "/api/register",
    async (request, reply) => {
      const username = request.body?.username?.trim();
      const password = request.body?.password;

      if (!username || !isValidUsername(username)) {
        return reply.code(400).send({
          error: { code: "validation_error", message: "Invalid username" },
        });
      }
      if (!password || !isValidPassword(password)) {
        return reply.code(400).send({
          error: { code: "validation_error", message: "Password must be 12 to 128 characters" },
        });
      }

      const passwordHash = await hashPassword(password);
      const now = Date.now();

      try {
        const result = getDatabase().prepare(`
          INSERT INTO users (username, password_hash, created_at)
          VALUES (?, ?, ?)
        `).run(username, passwordHash, now);
        const userId = Number(result.lastInsertRowid);
        await createSession(reply, userId);
        const response: RegisterResponse = {
          user: { username },
        };
        return reply.code(201).send(response);
      } catch (error: unknown) {
        if (
          error instanceof Error
          && "code" in error
          && error.code === "SQLITE_CONSTRAINT_UNIQUE"
        ) {
          return reply.code(409).send({
            error: { code: "conflict", message: "Username is already in use" },
          });
        }
        throw error;
      }
    },
  );

  app.post<{ Body: LoginRequest }>(
    "/api/login",
    {
      config: {
        rateLimit: {
          max: config.loginRateLimit.max,
          timeWindow: config.loginRateLimit.timeWindow,
          keyGenerator: (request) => {
            const body = request.body as LoginRequest | undefined;
            return `${request.ip}:${body?.username?.trim().toLowerCase() ?? "unknown"}`;
          },
        },
      },
    },
    async (request, reply) => {
      const username = request.body?.username?.trim();
      const password = request.body?.password;

      if (!username || !password) {
        return reply.code(400).send({
          error: { code: "validation_error", message: "Username and password are required" },
        });
      }

      const user = getDatabase().prepare(`
        SELECT id, password_hash
        FROM users
        WHERE username = ?
      `).get(username) as { id: number; password_hash: string } | undefined;

      const valid = user
        ? await verifyPassword(user.password_hash, password)
        : false;

      if (!valid || !user) {
        return reply.code(401).send({
          error: { code: "unauthorized", message: "Invalid username or password" },
        });
      }

      const response: LoginResponse = {
        user: { username },
      };
      await createSession(reply, user.id);
      return reply.send(response);
    },
  );

  app.post(
    "/api/logout",
    { preHandler: requireSession },
    async (request, reply) => {
      const token = request.cookies[config.sessionCookie.name];
      if (token) {
        getDatabase().prepare(
          "DELETE FROM sessions WHERE id = ?",
        ).run(hashSessionToken(token));
      }
      reply.clearCookie(config.sessionCookie.name, {
        path: "/",
        httpOnly: config.sessionCookie.httpOnly,
        sameSite: config.sessionCookie.sameSite,
        secure: config.sessionCookie.secure,
      });
      const response: LogoutResponse = { ok: true };
      return reply.send(response);
    },
  );

  app.get(
    "/api/me",
    { preHandler: requireSession },
    async (request, reply) => {
      const response: MeResponse = {
        user: { username: request.authenticatedUser!.username },
      };
      return reply.send(response);
    },
  );
};

async function createSession(
  reply: FastifyReply,
  userId: number,
): Promise<void> {
  const token = randomBytes(32).toString("base64url");
  const now = Date.now();
  const expiresAt = now + config.sessionTtlSeconds * 1000;

  getDatabase().prepare(`
    INSERT INTO sessions (id, user_id, created_at, expires_at)
    VALUES (?, ?, ?, ?)
  `).run(hashSessionToken(token), userId, now, expiresAt);

  getDatabase().prepare(
    "DELETE FROM sessions WHERE expires_at <= ?",
  ).run(now);

  reply.setCookie(config.sessionCookie.name, token, {
    path: "/",
    httpOnly: config.sessionCookie.httpOnly,
    sameSite: config.sessionCookie.sameSite,
    secure: config.sessionCookie.secure,
    maxAge: config.sessionTtlSeconds,
  });
}
