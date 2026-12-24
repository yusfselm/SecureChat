/**
 * Owner: A
 * Session and conversation-membership authorization.
 */
import { createHash } from "node:crypto";
import type { FastifyReply, FastifyRequest } from "fastify";
import { config } from "../config.ts";
import { getDatabase } from "../db/index.ts";

export interface AuthenticatedUser {
  id: number;
  username: string;
}

declare module "fastify" {
  interface FastifyRequest {
    authenticatedUser?: AuthenticatedUser;
  }
}

export function hashSessionToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export async function requireSession(
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  const token = request.cookies[config.sessionCookie.name];
  if (!token) {
    reply.code(401).send({
      error: { code: "unauthorized", message: "Authentication required" },
    });
    return;
  }

  const now = Date.now();
  const session = getDatabase().prepare(`
    SELECT s.user_id AS id, u.username
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.id = ? AND s.expires_at > ?
  `).get(hashSessionToken(token), now) as
    | { id: number; username: string }
    | undefined;

  if (!session) {
    getDatabase().prepare(
      "DELETE FROM sessions WHERE id = ?",
    ).run(hashSessionToken(token));
    reply.code(401).send({
      error: { code: "unauthorized", message: "Session is invalid or expired" },
    });
    return;
  }

  request.authenticatedUser = session;
}

export async function requireConversationMember(
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  if (!request.authenticatedUser) {
    reply.code(401).send({
      error: { code: "unauthorized", message: "Authentication required" },
    });
    return;
  }

  const params = request.params as { id?: string };
  if (!params.id) {
    reply.code(400).send({
      error: { code: "validation_error", message: "Conversation id is required" },
    });
    return;
  }

  const membership = getDatabase().prepare(`
    SELECT 1
    FROM conversations
    WHERE id = ? AND (user_a = ? OR user_b = ?)
  `).get(params.id, request.authenticatedUser.id, request.authenticatedUser.id);

  if (!membership) {
    reply.code(403).send({
      error: { code: "forbidden", message: "Conversation access denied" },
    });
  }
}
