import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import {
  PeerKeyStore,
  fromBase64,
  generateIdentityKeyPair,
  toBase64,
} from "@securechat/crypto-core";
import type { HandshakeResult } from "@securechat/crypto-core";
import type { ClientToServer, ServerToClient } from "@securechat/protocol";
import { HandshakeManager } from "../../client/src/session/HandshakeManager.ts";
import type { HandshakeWarning } from "../../client/src/session/HandshakeManager.ts";

/**
 * Owner: B – PDF §10, Experiment 04 "Key substitution".
 *
 * Threat model (PDF §3): the attacker controls the server and the network. It can replace,
 * drop, replay and inject any handshake message. Here the "server" is a relay that applies a
 * tamper function to every message before delivering it. Alice and Bob run the real client
 * HandshakeManager and the real crypto-core handshake.
 *
 * Command:  npx vitest run packages/experiments/tests/04-key-substitution.test.ts
 */

const CONVERSATION = "conv-1";

// ---- test world: two clients and a malicious relay ----------------------------------------------

type Tamper = (msg: ServerToClient) => ServerToClient | ServerToClient[] | null;

interface Client {
  id: string;
  identity: ReturnType<typeof generateIdentityKeyPair>;
  peers: PeerKeyStore;
  manager: HandshakeManager;
  established: HandshakeResult[];
  warnings: HandshakeWarning[];
}

class World {
  readonly alice: Client;
  readonly bob: Client;
  readonly delivered: ServerToClient[] = []; // everything the relay delivered, for replay
  sent = 0; // messages clients handed to the relay
  private readonly queue: Array<{ to: Client; msg: ServerToClient }> = [];
  tamper: Tamper = (m) => m;

  constructor(options: { aliceVerifiesBob?: boolean; bobVerifiesAlice?: boolean } = {}) {
    this.alice = this.makeClient("alice");
    this.bob = this.makeClient("bob");
    if (options.aliceVerifiesBob ?? true) this.verify(this.alice, this.bob);
    if (options.bobVerifiesAlice ?? true) this.verify(this.bob, this.alice);
  }

  private makeClient(id: string): Client {
    const identity = generateIdentityKeyPair();
    const peers = new PeerKeyStore();
    const established: HandshakeResult[] = [];
    const warnings: HandshakeWarning[] = [];
    const manager = new HandshakeManager({
      selfId: id,
      identity,
      peers,
      send: (message) => this.relay(id, message),
      onEstablished: (r) => established.push(r),
      onWarning: (w) => warnings.push(w),
    });
    return { id, identity, peers, manager, established, warnings };
  }

  /** `a` compared `b`'s fingerprint out of band and pressed Verify. */
  verify(a: Client, b: Client): void {
    a.manager.observePeerKey(b.id, b.identity.publicKey);
    a.manager.markVerified(b.id, b.identity.publicKey);
  }

  /** The relay adds the authenticated sender in `from`, like the real server does. */
  private relay(from: string, message: ClientToServer): void {
    this.sent++;
    const to = from === "alice" ? this.bob : this.alice;
    const out = this.tamper({ ...message, from });
    for (const msg of out === null ? [] : Array.isArray(out) ? out : [out]) {
      this.delivered.push(msg);
      this.queue.push({ to, msg });
    }
  }

  /** Deliver queued messages until the conversation is quiet. */
  run(): void {
    while (this.queue.length > 0) {
      const { to, msg } = this.queue.shift()!;
      to.manager.handleServerMessage(msg);
    }
  }

  /** Inject a message that did not come from a client (replay / forgery by the relay). */
  inject(to: Client, msg: ServerToClient): void {
    this.queue.push({ to, msg });
    this.run();
  }
}

// ---- helpers ------------------------------------------------------------------------------------

function freshX25519PublicKey(): string {
  return toBase64(x25519.getPublicKey(x25519.utils.randomSecretKey()));
}

function flipFirstByte(base64: string): string {
  const bytes = fromBase64(base64);
  bytes[0] = bytes[0]! ^ 0x01;
  return toBase64(bytes);
}

function codes(client: Client): string[] {
  return client.warnings.map((w) => w.code);
}

// ---- experiment ---------------------------------------------------------------------------------

describe("Experiment 04 – Key substitution", () => {
  it("control: with an honest relay both sides establish the same session", () => {
    const w = new World();
    expect(w.alice.manager.start(CONVERSATION, "bob")).toBe(true);
    w.run();

    expect(w.alice.established).toHaveLength(1);
    expect(w.bob.established).toHaveLength(1);
    expect(w.alice.established[0]!.rootKey).toEqual(w.bob.established[0]!.rootKey);
    expect(w.alice.established[0]!.transcriptHash).toEqual(w.bob.established[0]!.transcriptHash);
    expect(w.alice.warnings).toEqual([]);
    expect(w.bob.warnings).toEqual([]);
  });

  describe("modified handshake keys stop the exchange", () => {
    it("relay replaces the initiator's ephemeral key in message 1", () => {
      const w = new World();
      w.tamper = (m) =>
        m.type === "handshake_init"
          ? { ...m, payload: { ...m.payload, initiatorEphemeralPublicKey: freshX25519PublicKey() } }
          : m;
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();

      expect(codes(w.alice)).toEqual(["bad-signature"]); // Bob signed a transcript with the attacker's key
      expect(w.alice.established).toHaveLength(0);
      expect(w.bob.established).toHaveLength(0);
      expect(w.alice.manager.isActive(CONVERSATION)).toBe(false);
    });

    it("relay replaces the responder's ephemeral key in message 2", () => {
      const w = new World();
      w.tamper = (m) =>
        m.type === "handshake_response"
          ? { ...m, payload: { ...m.payload, responderEphemeralPublicKey: freshX25519PublicKey() } }
          : m;
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();

      expect(codes(w.alice)).toEqual(["bad-signature"]);
      expect(w.alice.established).toHaveLength(0);
      expect(w.bob.established).toHaveLength(0);
    });

    it("relay replaces both ephemeral keys (classic man in the middle)", () => {
      const w = new World();
      w.tamper = (m) => {
        if (m.type === "handshake_init") {
          return { ...m, payload: { ...m.payload, initiatorEphemeralPublicKey: freshX25519PublicKey() } };
        }
        if (m.type === "handshake_response") {
          return { ...m, payload: { ...m.payload, responderEphemeralPublicKey: freshX25519PublicKey() } };
        }
        return m;
      };
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();

      expect(codes(w.alice)).toEqual(["bad-signature"]);
      expect(w.alice.established).toHaveLength(0);
      expect(w.bob.established).toHaveLength(0);
    });

    it("relay replaces an ephemeral key with an invalid (all-zero) key", () => {
      const w = new World();
      w.tamper = (m) =>
        m.type === "handshake_init"
          ? { ...m, payload: { ...m.payload, initiatorEphemeralPublicKey: toBase64(new Uint8Array(32)) } }
          : m;
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();

      expect(codes(w.bob)).toEqual(["invalid"]);
      expect(w.alice.established).toHaveLength(0);
      expect(w.bob.established).toHaveLength(0);
    });
  });

  describe("substituted identity key stops the exchange", () => {
    it("server returns a different identity key than the verified one", () => {
      const w = new World();
      const mallory = generateIdentityKeyPair();

      expect(w.alice.manager.status("bob")).toBe("verified");
      expect(w.alice.manager.observePeerKey("bob", mallory.publicKey)).toBe("key-changed");

      expect(codes(w.alice)).toEqual(["key-changed"]);
      expect(w.alice.manager.status("bob")).toBe("key-changed");
      // The old verification is gone: Alice cannot start a session with the substituted key.
      expect(w.alice.manager.start(CONVERSATION, "bob")).toBe(false);
      expect(codes(w.alice)).toEqual(["key-changed", "not-verified"]);
      expect(w.sent).toBe(0);
    });

    it("the key changes while a handshake is running: the attempt is aborted", () => {
      const w = new World();
      w.alice.manager.start(CONVERSATION, "bob"); // message 1 is queued, not yet delivered
      expect(w.alice.manager.isActive(CONVERSATION)).toBe(true);

      w.alice.manager.observePeerKey("bob", generateIdentityKeyPair().publicKey);
      expect(w.alice.manager.isActive(CONVERSATION)).toBe(false);
      w.run(); // Bob answers, but Alice no longer has an attempt

      expect(codes(w.alice)).toEqual(["key-changed"]);
      expect(w.alice.established).toHaveLength(0);
      expect(w.bob.established).toHaveLength(0);
    });

    it("an attacker answers as 'bob' with its own identity key", () => {
      const w = new World();
      // Mallory is a different client that claims the user name "bob" and signs with her own key.
      const mallory = new World({ aliceVerifiesBob: false });
      mallory.verify(mallory.bob, w.alice); // the attacker knows Alice's real key (public)
      w.alice.manager.start(CONVERSATION, "bob");
      const message1 = w.delivered[0]!; // the relay hands message 1 to Mallory instead of Bob
      mallory.inject(mallory.bob, message1); // Mallory's "bob" answers message 1
      const forgedResponse = mallory.delivered[0]!;
      if (forgedResponse.type !== "handshake_response") throw new Error("expected a handshake_response");

      w.inject(w.alice, { ...forgedResponse, from: "bob" });

      expect(codes(w.alice)).toEqual(["bad-signature"]);
      expect(w.alice.established).toHaveLength(0);
    });

    it("peer that was never verified cannot start or be answered", () => {
      const w = new World({ aliceVerifiesBob: false });
      expect(w.alice.manager.start(CONVERSATION, "bob")).toBe(false);
      expect(codes(w.alice)).toEqual(["not-verified"]);
      expect(w.sent).toBe(0); // nothing was sent to the server
    });
  });

  describe("invalid signatures and confirmations stop the exchange", () => {
    it("tampered responder signature (message 2)", () => {
      const w = new World();
      w.tamper = (m) =>
        m.type === "handshake_response"
          ? { ...m, payload: { ...m.payload, responderSignature: flipFirstByte(m.payload.responderSignature) } }
          : m;
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();
      expect(codes(w.alice)).toEqual(["bad-signature"]);
      expect(w.alice.established).toHaveLength(0);
    });

    it("tampered responder confirmation (message 2)", () => {
      const w = new World();
      w.tamper = (m) =>
        m.type === "handshake_response"
          ? { ...m, payload: { ...m.payload, responderConfirmation: flipFirstByte(m.payload.responderConfirmation) } }
          : m;
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();
      expect(codes(w.alice)).toEqual(["bad-confirmation"]);
      expect(w.alice.established).toHaveLength(0);
    });

    it("tampered initiator signature (message 3)", () => {
      const w = new World();
      w.tamper = (m) =>
        m.type === "handshake_finish"
          ? { ...m, payload: { ...m.payload, initiatorSignature: flipFirstByte(m.payload.initiatorSignature) } }
          : m;
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();
      expect(codes(w.bob)).toEqual(["bad-signature"]);
      expect(w.bob.established).toHaveLength(0);
    });

    it("tampered initiator confirmation (message 3)", () => {
      const w = new World();
      w.tamper = (m) =>
        m.type === "handshake_finish"
          ? { ...m, payload: { ...m.payload, initiatorConfirmation: flipFirstByte(m.payload.initiatorConfirmation) } }
          : m;
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();
      expect(codes(w.bob)).toEqual(["bad-confirmation"]);
      expect(w.bob.established).toHaveLength(0);
    });
  });

  describe("replayed handshake messages are not accepted", () => {
    it("replayed messages 1, 2 and 3 after a completed handshake change nothing", () => {
      const w = new World();
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();
      expect(w.alice.established).toHaveLength(1);
      expect(w.bob.established).toHaveLength(1);

      const sentBefore = w.sent;
      const [m1, m2, m3] = w.delivered;
      w.inject(w.bob, m1!); // old init: Bob must not answer a session id he already used
      w.inject(w.alice, m2!); // old response: Alice has no active attempt
      w.inject(w.bob, m3!); // old finish: Bob has no active attempt

      expect(w.sent).toBe(sentBefore); // nobody answered
      expect(w.alice.established).toHaveLength(1);
      expect(w.bob.established).toHaveLength(1);
      expect(w.alice.warnings).toEqual([]);
      expect(w.bob.warnings).toEqual([]);
    });

    it("a message 2 from an older attempt cannot complete a new attempt", () => {
      const w = new World();
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();
      const oldResponse = w.delivered[1]!;

      // New attempt (new session id). The relay answers it with the OLD response.
      w.tamper = () => null; // drop the real message 1 so Bob does not answer
      w.alice.manager.start(CONVERSATION, "bob");
      w.run();
      w.inject(w.alice, oldResponse);

      expect(w.alice.established).toHaveLength(1); // still only the first session
      expect(w.alice.manager.isActive(CONVERSATION)).toBe(true); // new attempt is untouched
    });
  });
});
