import { describe, expect, it } from "vitest";
import { encodeFields, utf8 } from "../src/encoding.ts";
import {
  type HandshakeContext,
  type HandshakeErrorCode,
  type HandshakeInit,
  HandshakeError,
  handleFinish,
  handleInit,
  handleResponse,
  startHandshake,
} from "../src/handshake.ts";
import { PeerKeyStore, generateIdentityKeyPair, signWithIdentity } from "../src/identity.ts";
import type { KeyPair } from "../src/types.ts";

const CONVERSATION = "conv-1";

interface User {
  id: string;
  identity: KeyPair;
  peers: PeerKeyStore;
}

function user(id: string): User {
  return { id, identity: generateIdentityKeyPair(), peers: new PeerKeyStore() };
}

/** a observes b's key and marks it verified (as if the fingerprints were compared out of band). */
function verify(a: User, b: User): void {
  a.peers.observe(b.id, b.identity.publicKey);
  a.peers.markVerified(b.id, b.identity.publicKey);
}

function ctx(u: User): HandshakeContext {
  return { conversationId: CONVERSATION, selfId: u.id, identity: u.identity, peers: u.peers };
}

/** Alice and Bob who have verified each other. */
function setup(): { alice: User; bob: User } {
  const alice = user("alice");
  const bob = user("bob");
  verify(alice, bob);
  verify(bob, alice);
  return { alice, bob };
}

/** Run fn and check that it throws a HandshakeError with the given code. */
function expectHandshakeError(fn: () => unknown, code: HandshakeErrorCode): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(HandshakeError);
  expect((caught as HandshakeError).code).toBe(code);
}

function flipFirstByte(bytes: Uint8Array): Uint8Array {
  const copy = bytes.slice();
  copy[0] = copy[0]! ^ 0x01;
  return copy;
}

describe("handshake – normal operation", () => {
  it("both sides derive the same root key and transcript hash", () => {
    const { alice, bob } = setup();

    const { state: aState, message: m1 } = startHandshake(ctx(alice), "bob");
    const { state: bState, message: m2 } = handleInit(ctx(bob), "alice", m1);
    const { message: m3, result: aResult } = handleResponse(aState, m2);
    const bResult = handleFinish(bState, m3);

    expect(aResult.rootKey).toHaveLength(32);
    expect(aResult.rootKey).toEqual(bResult.rootKey);
    expect(aResult.transcriptHash).toEqual(bResult.transcriptHash);
    expect(aResult.sessionId).toEqual(bResult.sessionId);
    expect(aResult.sessionId).toHaveLength(16);

    expect(aResult.role).toBe("initiator");
    expect(bResult.role).toBe("responder");
    expect([aResult.selfId, aResult.peerId]).toEqual(["alice", "bob"]);
    expect([bResult.selfId, bResult.peerId]).toEqual(["bob", "alice"]);
    expect(aResult.conversationId).toBe(CONVERSATION);

    // Ratchet initialization data (PDF §7): R keeps EK_R, I knows EK_R.
    expect(bResult.ownRatchetKeyPair).toBeDefined();
    expect(aResult.peerRatchetPublicKey).toEqual(bResult.ownRatchetKeyPair!.publicKey);
    expect(aState.status).toBe("done");
    expect(bState.status).toBe("done");
  });

  it("message 1 carries version, algorithms, both identities and fresh random values", () => {
    const { alice } = setup();
    const a = startHandshake(ctx(alice), "bob").message;
    const b = startHandshake(ctx(alice), "bob").message;
    expect(a.version).toBe("SecureChat-v1");
    expect(a.algorithms.keyAgreement).toBe("X25519");
    expect([a.initiatorId, a.responderId]).toEqual(["alice", "bob"]);
    expect(a.sessionId).not.toEqual(b.sessionId);
    expect(a.initiatorNonce).not.toEqual(b.initiatorNonce);
    expect(a.initiatorEphemeralPublicKey).not.toEqual(b.initiatorEphemeralPublicKey);
  });

  it("every new session gets a different root key", () => {
    const { alice, bob } = setup();
    const run = () => {
      const s1 = startHandshake(ctx(alice), "bob");
      const s2 = handleInit(ctx(bob), "alice", s1.message);
      return handleResponse(s1.state, s2.message).result.rootKey;
    };
    expect(run()).not.toEqual(run());
  });

  it("deletes temporary secrets after the handshake", () => {
    const { alice, bob } = setup();
    const { state: aState, message: m1 } = startHandshake(ctx(alice), "bob");
    const { state: bState, message: m2 } = handleInit(ctx(bob), "alice", m1);
    const { message: m3 } = handleResponse(aState, m2);
    const bResult = handleFinish(bState, m3);

    const zero = new Uint8Array(32);
    expect(aState.ephemeral.privateKey).toEqual(zero); // EK_I private key
    expect(bState.confirmKey).toEqual(zero); // confirmation key
    // EK_R is kept on purpose: it is the responder's first ratchet key pair.
    expect(bResult.ownRatchetKeyPair!.privateKey).not.toEqual(zero);
  });
});

describe("handshake – peer verification is required", () => {
  it("initiator refuses an unverified peer", () => {
    const alice = user("alice");
    const bob = user("bob");
    alice.peers.observe("bob", bob.identity.publicKey); // known but not verified
    expectHandshakeError(() => startHandshake(ctx(alice), "bob"), "not-verified");
  });

  it("responder refuses an unverified initiator", () => {
    const alice = user("alice");
    const bob = user("bob");
    verify(alice, bob); // only one direction
    const { message } = startHandshake(ctx(alice), "bob");
    expectHandshakeError(() => handleInit(ctx(bob), "alice", message), "not-verified");
  });

  it("initiator stops if the peer's key changes during the handshake", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(bob), "alice", m1);
    alice.peers.observe("bob", generateIdentityKeyPair().publicKey); // server reports a new key
    expectHandshakeError(() => handleResponse(state, m2), "key-changed");
    expect(state.status).toBe("failed");
  });

  it("responder stops if the peer's key changes during the handshake", () => {
    const { alice, bob } = setup();
    const { state: aState, message: m1 } = startHandshake(ctx(alice), "bob");
    const { state: bState, message: m2 } = handleInit(ctx(bob), "alice", m1);
    const { message: m3 } = handleResponse(aState, m2);
    bob.peers.observe("alice", generateIdentityKeyPair().publicKey);
    expectHandshakeError(() => handleFinish(bState, m3), "key-changed");
    expect(bState.status).toBe("failed");
  });
});

describe("handshake – key substitution (man in the middle)", () => {
  it("replaced initiator ephemeral key in message 1 is detected by the initiator", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const attackerKey = startHandshake(ctx(alice), "bob").message.initiatorEphemeralPublicKey; // valid X25519 key
    const forged: HandshakeInit = { ...m1, initiatorEphemeralPublicKey: attackerKey };
    const { message: m2 } = handleInit(ctx(bob), "alice", forged);
    expectHandshakeError(() => handleResponse(state, m2), "bad-signature");
  });

  it("replaced responder ephemeral key in message 2 is rejected", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(bob), "alice", m1);
    const mallory = handleInit(ctx(bob), "alice", m1).message; // another valid EK_R
    expectHandshakeError(
      () => handleResponse(state, { ...m2, responderEphemeralPublicKey: mallory.responderEphemeralPublicKey }),
      "bad-signature",
    );
  });

  it("an attacker with its own identity key cannot pretend to be the verified peer", () => {
    const { alice } = setup();
    const mallory = user("bob"); // claims to be bob, but has a different identity key
    mallory.peers.observe("alice", alice.identity.publicKey);
    mallory.peers.markVerified("alice", alice.identity.publicKey);
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(mallory), "alice", m1);
    expectHandshakeError(() => handleResponse(state, m2), "bad-signature");
  });

  it("an attacker who knows the transcript but not the confirmation key is rejected", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(bob), "alice", m1);
    expectHandshakeError(
      () => handleResponse(state, { ...m2, responderConfirmation: flipFirstByte(m2.responderConfirmation) }),
      "bad-confirmation",
    );
  });

  it("signatures are bound to the role label (a responder signature cannot be reused as initiator)", () => {
    const { alice, bob } = setup();
    const { state: aState, message: m1 } = startHandshake(ctx(alice), "bob");
    const { state: bState, message: m2 } = handleInit(ctx(bob), "alice", m1);
    const { message: m3 } = handleResponse(aState, m2);
    // Alice's key signing the same transcript with the RESPONDER label must not pass as message 3.
    const wrongLabel = signWithIdentity(
      alice.identity.privateKey,
      encodeFields([utf8("SecureChat-v1-Responder"), bState.transcript]),
    );
    expectHandshakeError(() => handleFinish(bState, { ...m3, initiatorSignature: wrongLabel }), "bad-signature");
  });
});

describe("handshake – tampered messages", () => {
  it("rejects a tampered responder signature", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(bob), "alice", m1);
    expectHandshakeError(
      () => handleResponse(state, { ...m2, responderSignature: flipFirstByte(m2.responderSignature) }),
      "bad-signature",
    );
    expect(state.status).toBe("failed");
  });

  it("rejects a tampered responder nonce", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(bob), "alice", m1);
    expectHandshakeError(
      () => handleResponse(state, { ...m2, responderNonce: flipFirstByte(m2.responderNonce) }),
      "bad-signature",
    );
  });

  it("rejects a tampered initiator signature or confirmation in message 3", () => {
    for (const field of ["initiatorSignature", "initiatorConfirmation"] as const) {
      const { alice, bob } = setup();
      const { state: aState, message: m1 } = startHandshake(ctx(alice), "bob");
      const { state: bState, message: m2 } = handleInit(ctx(bob), "alice", m1);
      const { message: m3 } = handleResponse(aState, m2);
      const code = field === "initiatorSignature" ? "bad-signature" : "bad-confirmation";
      expectHandshakeError(() => handleFinish(bState, { ...m3, [field]: flipFirstByte(m3[field]) }), code);
      expect(bState.status).toBe("failed");
    }
  });

  it("after a rejected message the attempt is over (the real message is not accepted later)", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(bob), "alice", m1);
    expectHandshakeError(
      () => handleResponse(state, { ...m2, responderSignature: flipFirstByte(m2.responderSignature) }),
      "bad-signature",
    );
    expectHandshakeError(() => handleResponse(state, m2), "stale");
  });
});

describe("handshake – invalid message 1", () => {
  it("rejects wrong version, algorithms, identities and sizes", () => {
    const { alice, bob } = setup();
    const { message: m1 } = startHandshake(ctx(alice), "bob");
    const cases: Array<[string, HandshakeInit, string]> = [
      ["wrong version", { ...m1, version: "SecureChat-v0" }, "alice"],
      ["weaker algorithm", { ...m1, algorithms: { ...m1.algorithms, aead: "AES-128-CBC" } }, "alice"],
      ["extra algorithm", { ...m1, algorithms: { ...m1.algorithms, extra: "x" } }, "alice"],
      ["addressed to someone else", { ...m1, responderId: "carol" }, "alice"],
      ["initiator is not the sender", m1, "carol"],
      ["short session id", { ...m1, sessionId: m1.sessionId.slice(0, 15) }, "alice"],
      ["short nonce", { ...m1, initiatorNonce: m1.initiatorNonce.slice(0, 31) }, "alice"],
      ["short ephemeral key", { ...m1, initiatorEphemeralPublicKey: new Uint8Array(31) }, "alice"],
      ["all-zero ephemeral key", { ...m1, initiatorEphemeralPublicKey: new Uint8Array(32) }, "alice"],
    ];
    for (const [label, msg, from] of cases) {
      let caught: unknown;
      try {
        handleInit(ctx(bob), from, msg);
      } catch (err) {
        caught = err;
      }
      expect(caught, label).toBeInstanceOf(HandshakeError);
      expect((caught as HandshakeError).code, label).toBe("invalid");
    }
  });
});

describe("handshake – stale and duplicate messages", () => {
  it("ignores a response for another session id without breaking the active attempt", () => {
    const { alice, bob } = setup();
    const { state, message: m1 } = startHandshake(ctx(alice), "bob");
    const { message: m2 } = handleInit(ctx(bob), "alice", m1);

    const old = startHandshake(ctx(alice), "bob"); // an older, different attempt
    const oldResponse = handleInit(ctx(bob), "alice", old.message).message;
    expectHandshakeError(() => handleResponse(state, oldResponse), "stale");
    expect(state.status).toBe("awaiting-response");

    // The real response still works.
    expect(handleResponse(state, m2).result.rootKey).toHaveLength(32);
  });

  it("rejects a replayed message 2 and message 3 after the handshake is done", () => {
    const { alice, bob } = setup();
    const { state: aState, message: m1 } = startHandshake(ctx(alice), "bob");
    const { state: bState, message: m2 } = handleInit(ctx(bob), "alice", m1);
    const { message: m3 } = handleResponse(aState, m2);
    handleFinish(bState, m3);

    expectHandshakeError(() => handleResponse(aState, m2), "stale");
    expectHandshakeError(() => handleFinish(bState, m3), "stale");
  });

  it("rejects message 3 for another session id", () => {
    const { alice, bob } = setup();
    const { state: aState, message: m1 } = startHandshake(ctx(alice), "bob");
    const { state: bState, message: m2 } = handleInit(ctx(bob), "alice", m1);
    const { message: m3 } = handleResponse(aState, m2);
    expectHandshakeError(() => handleFinish(bState, { ...m3, sessionId: flipFirstByte(m3.sessionId) }), "stale");
    expect(handleFinish(bState, m3).rootKey).toHaveLength(32);
  });
});
