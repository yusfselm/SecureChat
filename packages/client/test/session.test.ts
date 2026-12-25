import { afterEach, describe, expect, it, vi } from "vitest";
import { generateIdentityKeyPair, toBase64, utf8 } from "@securechat/crypto-core";
import type { HandshakeResult } from "@securechat/crypto-core";
import type { ClientToServer, ServerToClient } from "@securechat/protocol";
import type { HandshakeWarning } from "../src/session/HandshakeManager.ts";
import { SessionManager } from "../src/session/SessionManager.ts";
import type { ChatMessage } from "../src/session/SessionManager.ts";
import { sessionAssociatedData } from "../src/session/ratchetInit.ts";

/**
 * Owner: B – session layer: key upload, verification, handshake, hand-over to the ratchet.
 * FakeServer behaves like packages/server: it stores public keys, adds `from`, and sends every
 * message to BOTH members (the sender gets an echo).
 */
const CONV = "conv-1";

class FakeServer {
  readonly keys = new Map<string, string>();
  readonly clients = new Map<string, SessionManager>();
  readonly seen: ServerToClient[] = [];
  drop: (m: ServerToClient) => boolean = () => false;
  tamper: (m: ServerToClient) => ServerToClient = (m) => m;
  private queue: ServerToClient[] = [];

  relay(from: string, message: ClientToServer): void {
    this.queue.push({ ...message, from });
  }

  /** Like the real server: upload, then tell everyone. */
  setKey(username: string, key: string): void {
    this.keys.set(username, key);
    this.queue.push({ type: "identity_key_changed", username });
  }

  async run(): Promise<void> {
    while (this.queue.length > 0) {
      const original = this.queue.shift()!;
      this.seen.push(original);
      if (this.drop(original)) continue;
      for (const client of this.clients.values()) client.handleServerMessage(this.tamper(original));
      for (let i = 0; i < 5; i++) await Promise.resolve(); // let key requests finish
    }
  }
}

interface TestClient {
  id: string;
  sessions: SessionManager;
  warnings: HandshakeWarning[];
  chats: ChatMessage[];
}

async function client(server: FakeServer, id: string): Promise<TestClient> {
  const warnings: HandshakeWarning[] = [];
  const chats: ChatMessage[] = [];
  const sessions = new SessionManager({
    selfId: id,
    send: (m) => server.relay(id, m),
    publishIdentityKey: async (key) => server.setKey(id, key),
    fetchIdentityKey: async (username) => {
      const key = server.keys.get(username);
      if (!key) throw new Error("not found");
      return key;
    },
    onChange: () => undefined,
    onWarning: (w) => warnings.push(w),
    onChatMessage: (m) => chats.push(m),
  });
  server.clients.set(id, sessions);
  await sessions.publishKey();
  return { id, sessions, warnings, chats };
}

async function verify(a: TestClient, b: TestClient): Promise<void> {
  await a.sessions.loadPeer(b.id);
  a.sessions.markVerified(b.id, b.sessions.ownPublicKey);
}

async function setup() {
  const server = new FakeServer();
  const alice = await client(server, "alice");
  const bob = await client(server, "bob");
  await server.run();
  await verify(alice, bob);
  await verify(bob, alice);
  return { server, alice, bob };
}

const codes = (c: TestClient) => c.warnings.map((w) => w.code);
const status = (c: TestClient) => c.sessions.sessionStatus(CONV);
const text = (b: Uint8Array) => new TextDecoder().decode(b);

async function send(from: TestClient, to: TestClient, message: string): Promise<string> {
  const packet = await (await from.sessions.getSession(CONV)!.ratchet).encrypt(utf8(message));
  return text(await (await to.sessions.getSession(CONV)!.ratchet).decrypt(packet));
}

afterEach(() => vi.useRealTimers());

describe("session setup", () => {
  it("handshake result initializes both ratchets and messages work in both directions", async () => {
    const { server, alice, bob } = await setup();
    expect(status(alice)).toBe("none");
    expect(await alice.sessions.startSession(CONV, "bob")).toBe(true);
    expect(status(alice)).toBe("connecting");
    await server.run();

    expect([status(alice), status(bob)]).toEqual(["established", "established"]);
    expect(alice.sessions.getSession(CONV)!.sessionId).toEqual(bob.sessions.getSession(CONV)!.sessionId);
    expect(await send(alice, bob, "hello")).toBe("hello");
    expect(await send(bob, alice, "hi")).toBe("hi");
    expect(await send(alice, bob, "how are you")).toBe("how are you");
    expect([...codes(alice), ...codes(bob)]).toEqual([]);
  });

  it("uploads only the public key", async () => {
    const { server, alice } = await setup();
    expect(server.keys.get("alice")).toBe(toBase64(alice.sessions.ownPublicKey));
    expect(alice.sessions.ownPublicKey).toHaveLength(32);
  });

  it("does not start with an unverified peer", async () => {
    const server = new FakeServer();
    const alice = await client(server, "alice");
    await client(server, "bob");
    expect(await alice.sessions.startSession(CONV, "bob")).toBe(false);
    expect(codes(alice)).toEqual(["not-verified"]);
    expect(status(alice)).toBe("none");
  });

  it("a packet from one session is rejected in another session", async () => {
    const { server, alice, bob } = await setup();
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    const oldPacket = await (await alice.sessions.getSession(CONV)!.ratchet).encrypt(utf8("old"));
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    const bobRatchet = await bob.sessions.getSession(CONV)!.ratchet;
    await expect(bobRatchet.decrypt(oldPacket)).rejects.toThrow();
    expect(await send(alice, bob, "new")).toBe("new"); // the rejected packet changed nothing
  });

  it("passes chat messages of the peer on, but not our own echo", async () => {
    const { server, alice, bob } = await setup();
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    server.relay("alice", { type: "chat_message", conversationId: CONV, payload: {} as never });
    await server.run();
    expect(bob.chats).toHaveLength(1);
    expect(alice.chats).toHaveLength(0);
  });
});

describe("associated data", () => {
  const result = (change: Partial<HandshakeResult> = {}): HandshakeResult => ({
    role: "initiator",
    sessionId: new Uint8Array(16).fill(1),
    conversationId: CONV,
    selfId: "alice",
    peerId: "bob",
    transcriptHash: new Uint8Array(32).fill(2),
    rootKey: new Uint8Array(32).fill(3),
    ...change,
  });
  const base = sessionAssociatedData(result());

  it("is the same on both sides", () => {
    expect(sessionAssociatedData(result({ role: "responder", selfId: "bob", peerId: "alice" }))).toEqual(base);
  });

  it("changes with the conversation, session, users and transcript", () => {
    const changes: Partial<HandshakeResult>[] = [
      { conversationId: "conv-2" },
      { sessionId: new Uint8Array(16).fill(9) },
      { selfId: "mallory" },
      { peerId: "mallory" },
      { transcriptHash: new Uint8Array(32).fill(9) },
    ];
    for (const change of changes) expect(sessionAssociatedData(result(change))).not.toEqual(base);
  });
});

describe("identity key change", () => {
  it("stops an established conversation until the user verifies again", async () => {
    const { server, alice, bob } = await setup();
    await alice.sessions.startSession(CONV, "bob");
    await server.run();

    const bob2 = await client(server, "bob"); // Bob restarts: new key pair, everything forgotten
    await server.run();
    expect(status(alice)).toBe("stopped");
    expect(alice.sessions.getSession(CONV)).toBeUndefined();
    expect(alice.sessions.peerStatus("bob")).toBe("key-changed");
    expect(codes(alice)).toEqual(["key-changed"]);
    expect(await alice.sessions.startSession(CONV, "bob")).toBe(false);

    await verify(alice, bob2);
    await verify(bob2, alice);
    expect(await alice.sessions.startSession(CONV, "bob")).toBe(true);
    await server.run();
    expect(await send(alice, bob2, "again")).toBe("again");
    bob.sessions.close();
  });

  it("a substituted key is noticed before the handshake starts, even without a notification", async () => {
    const { server, alice } = await setup();
    server.keys.set("bob", toBase64(generateIdentityKeyPair().publicKey)); // malicious server says nothing
    expect(await alice.sessions.startSession(CONV, "bob")).toBe(false);
    expect(codes(alice)).toContain("key-changed");
  });

  it("stops the conversation if the new key cannot be loaded", async () => {
    const { server, alice } = await setup();
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    server.keys.delete("bob");
    alice.sessions.handleServerMessage({ type: "identity_key_changed", username: "bob" });
    await vi.waitFor(() => expect(status(alice)).toBe("stopped"));
  });
});

describe("unfinished handshakes do not block the conversation", () => {
  it("a new attempt works after message 2 was modified", async () => {
    const { server, alice, bob } = await setup();
    server.tamper = (m) =>
      m.type === "handshake_response"
        ? { ...m, payload: { ...m.payload, responderNonce: toBase64(new Uint8Array(32)) } }
        : m;
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    expect(codes(alice)).toEqual(["bad-signature"]);
    expect(status(bob)).toBe("connecting"); // Bob still waits for message 3

    server.tamper = (m) => m;
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    expect(await send(alice, bob, "works")).toBe("works");
  });

  it("drops the attempt after the timeout and allows a new one", async () => {
    const { server, alice, bob } = await setup();
    vi.useFakeTimers();
    server.drop = (m) => m.type === "handshake_response";
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    vi.advanceTimersByTime(15_000);
    expect(codes(alice)).toEqual(["timeout"]);
    expect(codes(bob)).toEqual(["timeout"]);
    expect([status(alice), status(bob)]).toEqual(["none", "none"]);
    vi.useRealTimers();

    server.drop = () => false;
    await bob.sessions.startSession(CONV, "alice");
    await server.run();
    expect(await send(bob, alice, "works")).toBe("works");
  });

  it("both users start at the same time: one shared session", async () => {
    const { server, alice, bob } = await setup();
    await alice.sessions.startSession(CONV, "bob");
    await bob.sessions.startSession(CONV, "alice");
    await server.run();
    expect([status(alice), status(bob)]).toEqual(["established", "established"]);
    expect(await send(alice, bob, "one session")).toBe("one session");
    expect([...codes(alice), ...codes(bob)]).toEqual([]);
  });

  it("a replayed message 1 does not disturb the established session", async () => {
    const { server, alice, bob } = await setup();
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    const init = server.seen.find((m) => m.type === "handshake_init")!;
    bob.sessions.handleServerMessage(init);
    expect(status(bob)).toBe("established");
    expect(await send(alice, bob, "still here")).toBe("still here");
  });
});

describe("logout", () => {
  it("forgets sessions, peers and ignores later messages", async () => {
    const { server, alice, bob } = await setup();
    await alice.sessions.startSession(CONV, "bob");
    await server.run();
    alice.sessions.close();
    expect(alice.sessions.getSession(CONV)).toBeUndefined();
    expect(alice.sessions.peerStatus("bob")).toBe("unverified");
    await bob.sessions.startSession(CONV, "alice");
    await server.run();
    expect(status(alice)).toBe("none");
    bob.sessions.close();
  });
});
