import fastifyCookie from "@fastify/cookie";
import Fastify from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { closeDatabase, getDatabase, openDatabase } from "../src/db/index.ts";
import { config } from "../src/config.ts";
import {
  hashSessionToken,
  requireConversationMember,
  requireSession,
} from "../src/middleware/session.ts";

function createSession(userId: number): string {
  const token = `test-session-${userId}-${Date.now()}-${Math.random()}`;
  const now = Date.now();
  getDatabase().prepare(`
    INSERT INTO sessions (id, user_id, created_at, expires_at)
    VALUES (?, ?, ?, ?)
  `).run(
    hashSessionToken(token),
    userId,
    now,
    now + config.sessionTtlSeconds * 1000,
  );
  return `${config.sessionCookie.name}=${token}`;
}

async function buildAuthzApp() {
  openDatabase(":memory:");
  const app = Fastify({ logger: false });
  await app.register(fastifyCookie);

  app.get(
    "/api/conversations/:id/messages",
    { preHandler: [requireSession, requireConversationMember] },
    async (_request, reply) => reply.send({ messages: [] }),
  );
  app.post(
    "/api/conversations/:id/messages",
    { preHandler: [requireSession, requireConversationMember] },
    async (_request, reply) => reply.code(204).send(),
  );

  await app.ready();
  return app;
}

describe("conversation authorization", () => {
  beforeEach(() => {
    openDatabase(":memory:");
  });

  afterEach(() => {
    closeDatabase();
  });

  it("allows a conversation participant to read and post", async () => {
    const app = await buildAuthzApp();
    const now = Date.now();
    const alice = Number(getDatabase().prepare(`
      INSERT INTO users (username, password_hash, created_at)
      VALUES (?, ?, ?)
    `).run("alice", "$argon2id$test", now).lastInsertRowid);
    const bob = Number(getDatabase().prepare(`
      INSERT INTO users (username, password_hash, created_at)
      VALUES (?, ?, ?)
    `).run("bob", "$argon2id$test", now).lastInsertRowid);
    getDatabase().prepare(`
      INSERT INTO conversations (id, user_a, user_b, created_at)
      VALUES (?, ?, ?, ?)
    `).run("alice-bob", alice, bob, now);
    const cookie = createSession(alice);

    const read = await app.inject({
      method: "GET",
      url: "/api/conversations/alice-bob/messages",
      headers: { cookie },
    });
    const post = await app.inject({
      method: "POST",
      url: "/api/conversations/alice-bob/messages",
      headers: { cookie },
    });

    expect(read.statusCode).toBe(200);
    expect(post.statusCode).toBe(204);

    await app.close();
  });

  it("rejects a third user", async () => {
    const app = await buildAuthzApp();
    const now = Date.now();
    const alice = Number(getDatabase().prepare(`
      INSERT INTO users (username, password_hash, created_at)
      VALUES (?, ?, ?)
    `).run("alice", "$argon2id$test", now).lastInsertRowid);
    const bob = Number(getDatabase().prepare(`
      INSERT INTO users (username, password_hash, created_at)
      VALUES (?, ?, ?)
    `).run("bob", "$argon2id$test", now).lastInsertRowid);
    const charlie = Number(getDatabase().prepare(`
      INSERT INTO users (username, password_hash, created_at)
      VALUES (?, ?, ?)
    `).run("charlie", "$argon2id$test", now).lastInsertRowid);
    getDatabase().prepare(`
      INSERT INTO conversations (id, user_a, user_b, created_at)
      VALUES (?, ?, ?, ?)
    `).run("alice-bob", alice, bob, now);
    const cookie = createSession(charlie);

    const read = await app.inject({
      method: "GET",
      url: "/api/conversations/alice-bob/messages",
      headers: { cookie },
    });
    const post = await app.inject({
      method: "POST",
      url: "/api/conversations/alice-bob/messages",
      headers: { cookie },
    });

    expect(read.statusCode).toBe(403);
    expect(post.statusCode).toBe(403);

    await app.close();
  });

  it("rejects requests without a valid session", async () => {
    const app = await buildAuthzApp();

    const read = await app.inject({
      method: "GET",
      url: "/api/conversations/unknown/messages",
    });
    const post = await app.inject({
      method: "POST",
      url: "/api/conversations/unknown/messages",
    });

    expect(read.statusCode).toBe(401);
    expect(post.statusCode).toBe(401);

    await app.close();
  });

  it("rejects a nonexistent conversation", async () => {
    const app = await buildAuthzApp();
    const now = Date.now();
    const alice = Number(getDatabase().prepare(`
      INSERT INTO users (username, password_hash, created_at)
      VALUES (?, ?, ?)
    `).run("alice", "$argon2id$test", now).lastInsertRowid);
    const cookie = createSession(alice);

    const response = await app.inject({
      method: "GET",
      url: "/api/conversations/missing/messages",
      headers: { cookie },
    });

    expect(response.statusCode).toBe(403);

    await app.close();
  });

  it("rejects an expired or deleted session", async () => {
    const app = await buildAuthzApp();
    const now = Date.now();
    const alice = Number(getDatabase().prepare(`
      INSERT INTO users (username, password_hash, created_at)
      VALUES (?, ?, ?)
    `).run("alice", "$argon2id$test", now).lastInsertRowid);
    const token = "expired-session";
    getDatabase().prepare(`
      INSERT INTO sessions (id, user_id, created_at, expires_at)
      VALUES (?, ?, ?, ?)
    `).run(hashSessionToken(token), alice, now - 10_000, now - 1_000);

    const response = await app.inject({
      method: "GET",
      url: "/api/conversations/unknown/messages",
      headers: { cookie: `${config.sessionCookie.name}=${token}` },
    });

    expect(response.statusCode).toBe(401);

    await app.close();
  });
});
