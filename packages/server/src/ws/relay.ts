/**
 * Owner: A
 * Authenticated WebSocket relay and encrypted chat-message storage.
 */
import type { FastifyPluginAsync } from "fastify";
import type { ClientToServer, ServerToClient } from "@securechat/protocol";
import { getDatabase } from "../db/index.ts";
import { requireSession } from "../middleware/session.ts";

interface RelaySocket {
  readyState: number;
  send(data: string): void;
  on(event: "close", listener: () => void): unknown;
  on(event: "message", listener: (raw: unknown) => void): unknown;
}

const connections = new Map<string, Set<RelaySocket>>();
const OPEN = 1;

function addConnection(username: string, socket: RelaySocket): void {
  const sockets = connections.get(username) ?? new Set<RelaySocket>();
  sockets.add(socket);
  connections.set(username, sockets);
}

function removeConnection(username: string, socket: RelaySocket): void {
  const sockets = connections.get(username);
  if (!sockets) return;
  sockets.delete(socket);
  if (sockets.size === 0) connections.delete(username);
}

export function isUsernameOnline(username: string): boolean {
  return (connections.get(username)?.size ?? 0) > 0;
}

function broadcast(message: ServerToClient): void {
  const json = JSON.stringify(message);
  for (const sockets of connections.values()) {
    for (const socket of sockets) {
      if (socket.readyState === OPEN) socket.send(json);
    }
  }
}

export function broadcastIdentityKeyChanged(username: string): void {
  broadcast({ type: "identity_key_changed", username });
}

export const registerRelayRoutes: FastifyPluginAsync = async (app) => {
  app.get(
    "/ws",
    { websocket: true, preHandler: requireSession },
    (socket, request) => {
      const username = request.authenticatedUser!.username;
      addConnection(username, socket);
      broadcast({ type: "presence", username, online: true });

      socket.on("close", () => {
        removeConnection(username, socket);
        if (!isUsernameOnline(username)) {
          broadcast({ type: "presence", username, online: false });
        }
      });

      socket.on("message", (raw: unknown) => {
        void handleMessage(socket, username, raw);
      });
    },
  );
};

async function handleMessage(
  socket: RelaySocket,
  from: string,
  raw: unknown,
): Promise<void> {
  let message: ClientToServer;
  try {
    message = JSON.parse(rawToString(raw)) as ClientToServer;
  } catch {
    sendError(socket, "invalid_message", "Message must be valid JSON");
    return;
  }

  if (
    !message
    || typeof message !== "object"
    || !("type" in message)
    || !["handshake_init", "handshake_response", "handshake_finish", "chat_message"].includes(message.type)
    || typeof message.conversationId !== "string"
  ) {
    sendError(socket, "invalid_message", "Unsupported or malformed message");
    return;
  }

  const conversation = getDatabase().prepare(`
    SELECT c.id, a.username AS user_a, b.username AS user_b
    FROM conversations c
    JOIN users a ON a.id = c.user_a
    JOIN users b ON b.id = c.user_b
    WHERE c.id = ? AND (a.username = ? OR b.username = ?)
  `).get(message.conversationId, from, from) as
    | { id: string; user_a: string; user_b: string }
    | undefined;

  if (!conversation) {
    sendError(socket, "forbidden", "Conversation access denied");
    return;
  }

  const peer = conversation.user_a === from
    ? conversation.user_b
    : conversation.user_a;

  if (message.type === "chat_message") {
    const header = message.payload?.header;
    if (
      !header
      || header.conversationId !== message.conversationId
      || header.senderId !== from
      || header.receiverId !== peer
      || typeof header.sessionId !== "string"
      || typeof header.ratchetPublicKey !== "string"
      || typeof header.previousChainLength !== "number"
      || typeof header.messageNumber !== "number"
      || typeof message.payload.ciphertext !== "string"
    ) {
      sendError(socket, "invalid_message", "Invalid chat message");
      return;
    }

    let ciphertext: Buffer;
    try {
      ciphertext = Buffer.from(message.payload.ciphertext, "base64");
    } catch {
      sendError(socket, "invalid_message", "ciphertext is invalid base64");
      return;
    }
    if (ciphertext.length === 0) {
      sendError(socket, "invalid_message", "ciphertext is empty");
      return;
    }

    const sender = getDatabase().prepare(
      "SELECT id FROM users WHERE username = ?",
    ).get(from) as { id: number };

    getDatabase().prepare(`
      INSERT INTO messages
        (conversation_id, sender_id, header, ciphertext, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      message.conversationId,
      sender.id,
      JSON.stringify(header),
      ciphertext,
      Date.now(),
    );
  }

  const relayed = { ...message, from } as ServerToClient;
  for (const username of [from, peer]) {
    const sockets = connections.get(username);
    if (!sockets) continue;
    for (const peerSocket of sockets) {
      if (peerSocket.readyState === OPEN) {
        peerSocket.send(JSON.stringify(relayed));
      }
    }
  }
}

function sendError(socket: RelaySocket, code: string, message: string): void {
  if (socket.readyState === OPEN) {
    const error: ServerToClient = { type: "error", code, message };
    socket.send(JSON.stringify(error));
  }
}

function rawToString(raw: unknown): string {
  if (Buffer.isBuffer(raw)) return raw.toString("utf8");
  if (raw instanceof ArrayBuffer) return Buffer.from(raw).toString("utf8");
  if (Array.isArray(raw)) {
    return Buffer.concat(raw as Buffer[]).toString("utf8");
  }
  return String(raw);
}
