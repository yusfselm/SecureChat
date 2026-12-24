/**
 * Owner: A
 * Registered-user directory and Ed25519 public-key directory.
 */
import type { FastifyPluginAsync } from "fastify";
import type {
  IdentityKeyResponse,
  PublishIdentityKeyRequest,
  PublishIdentityKeyResponse,
  UserListResponse,
} from "@securechat/protocol";
import { getDatabase } from "../db/index.ts";
import { requireSession } from "../middleware/session.ts";
import { broadcastIdentityKeyChanged, isUsernameOnline } from "../ws/relay.ts";

export const registerUserRoutes: FastifyPluginAsync = async (app) => {
  app.get(
    "/api/users",
    { preHandler: requireSession },
    async (request, reply) => {
      const rows = getDatabase().prepare(`
        SELECT username
        FROM users
        ORDER BY username COLLATE NOCASE
      `).all() as Array<{ username: string }>;

      const response: UserListResponse = {
        users: rows
          .filter((row) => row.username !== request.authenticatedUser!.username)
          .map((row) => ({
            username: row.username,
            online: isUsernameOnline(row.username),
          })),
      };
      return reply.send(response);
    },
  );

  app.put<{ Body: PublishIdentityKeyRequest }>(
    "/api/keys/identity",
    { preHandler: requireSession },
    async (request, reply) => {
      const identityPublicKey = request.body?.identityPublicKey;
      if (!identityPublicKey) {
        return reply.code(400).send({
          error: { code: "validation_error", message: "identityPublicKey is required" },
        });
      }

      let publicKey: Buffer;
      try {
        publicKey = Buffer.from(identityPublicKey, "base64");
      } catch {
        return reply.code(400).send({
          error: { code: "validation_error", message: "identityPublicKey is invalid base64" },
        });
      }
      if (publicKey.length !== 32) {
        return reply.code(400).send({
          error: { code: "validation_error", message: "Ed25519 public key must be 32 bytes" },
        });
      }

      const now = Date.now();
      getDatabase().prepare(`
        INSERT INTO identity_keys (user_id, public_key, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
          public_key = excluded.public_key,
          updated_at = excluded.updated_at
      `).run(request.authenticatedUser!.id, publicKey, now);

      broadcastIdentityKeyChanged(request.authenticatedUser!.username);
      const response: PublishIdentityKeyResponse = { ok: true };
      return reply.send(response);
    },
  );

  app.get<{ Params: { username: string } }>(
    "/api/keys/identity/:username",
    { preHandler: requireSession },
    async (request, reply) => {
      const row = getDatabase().prepare(`
        SELECT u.username, k.public_key
        FROM users u
        LEFT JOIN identity_keys k ON k.user_id = u.id
        WHERE u.username = ?
      `).get(request.params.username) as
        | { username: string; public_key: Buffer | null }
        | undefined;

      if (!row || !row.public_key) {
        return reply.code(404).send({
          error: { code: "not_found", message: "Identity public key not found" },
        });
      }

      const response: IdentityKeyResponse = {
        username: row.username,
        identityPublicKey: row.public_key.toString("base64"),
      };
      return reply.send(response);
    },
  );
};
