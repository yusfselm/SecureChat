/**
 * Owner: A
 * One-to-one conversation creation and encrypted-message history.
 */
import { randomUUID } from "node:crypto";
import type { FastifyPluginAsync } from "fastify";
import type {
  ConversationMessagesResponse,
  ConversationResponse,
  CreateConversationRequest,
  EncryptedMessageRecord,
} from "@securechat/protocol";
import { getDatabase } from "../db/index.ts";
import {
  requireConversationMember,
  requireSession,
} from "../middleware/session.ts";

export const registerConversationRoutes: FastifyPluginAsync = async (app) => {
  app.post<{ Body: CreateConversationRequest }>(
    "/api/conversations",
    { preHandler: requireSession },
    async (request, reply) => {
      const username = request.body?.username?.trim();
      if (!username) {
        return reply.code(400).send({
          error: { code: "validation_error", message: "username is required" },
        });
      }
      if (username === request.authenticatedUser!.username) {
        return reply.code(400).send({
          error: { code: "validation_error", message: "Cannot create a conversation with yourself" },
        });
      }

      const peer = getDatabase().prepare(`
        SELECT id, username
        FROM users
        WHERE username = ?
      `).get(username) as { id: number; username: string } | undefined;

      if (!peer) {
        return reply.code(404).send({
          error: { code: "not_found", message: "User not found" },
        });
      }

      const selfId = request.authenticatedUser!.id;
      const firstId = Math.min(selfId, peer.id);
      const secondId = Math.max(selfId, peer.id);

      let conversation = getDatabase().prepare(`
        SELECT id
        FROM conversations
        WHERE user_a = ? AND user_b = ?
      `).get(firstId, secondId) as { id: string } | undefined;

      if (!conversation) {
        const id = randomUUID();
        getDatabase().prepare(`
          INSERT INTO conversations (id, user_a, user_b, created_at)
          VALUES (?, ?, ?, ?)
        `).run(id, firstId, secondId, Date.now());
        conversation = { id };
      }

      const response: ConversationResponse = {
        conversationId: conversation.id,
        participants: [request.authenticatedUser!.username, peer.username],
      };
      return reply.send(response);
    },
  );

  app.get<{ Params: { id: string } }>(
    "/api/conversations/:id/messages",
    { preHandler: [requireSession, requireConversationMember] },
    async (request, reply) => {
      const rows = getDatabase().prepare(`
        SELECT
          m.id,
          m.conversation_id,
          u.username AS sender,
          m.header,
          m.ciphertext,
          m.created_at
        FROM messages m
        JOIN users u ON u.id = m.sender_id
        WHERE m.conversation_id = ?
        ORDER BY m.created_at ASC, m.id ASC
      `).all(request.params.id) as Array<{
        id: number;
        conversation_id: string;
        sender: string;
        header: string;
        ciphertext: Buffer;
        created_at: number;
      }>;

      const messages: EncryptedMessageRecord[] = rows.map((row) => ({
        id: row.id,
        conversationId: row.conversation_id,
        sender: row.sender,
        header: JSON.parse(row.header) as EncryptedMessageRecord["header"],
        ciphertext: row.ciphertext.toString("base64"),
        createdAt: row.created_at,
      }));

      const response: ConversationMessagesResponse = {
        conversationId: request.params.id,
        messages,
      };
      return reply.send(response);
    },
  );
};
