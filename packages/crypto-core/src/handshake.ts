/**
 * Owner: B
 * Spec: PDF §6 "Authenticated key agreement". Protocol: docs/protocol.md §4.
 *
 * 3-message handshake between an initiator I and a responder R:
 *
 *   1. I -> R  HandshakeInit      version, algorithm ids, sessionId, both user ids, EK_I, nonce_I
 *   2. R -> I  HandshakeResponse  EK_R, nonce_R, sig_R, conf_R
 *   3. I -> R  HandshakeFinish    sig_I, conf_I
 *
 * Both sides build the same transcript (transcript.ts) from the exchanged values and their
 * VERIFIED identity keys (PeerKeyStore.verifiedKey). Then:
 *
 *   sig_X       = Ed25519.sign(IK_X_priv, enc[role label, transcript])
 *   dh          = X25519(own ephemeral private key, peer ephemeral public key)
 *   th          = SHA-256(transcript)
 *   rootKey     = HKDF-SHA256(ikm = dh, salt = th, info = "SecureChat-v1-RootKey",    32 bytes)
 *   confirmKey  = HKDF-SHA256(ikm = dh, salt = th, info = "SecureChat-v1-ConfirmKey", 32 bytes)
 *   conf_X      = HMAC-SHA256(confirmKey, enc[th, confirmation role label])
 *
 * The raw dh output is never used as a key. rootKey goes to the Double Ratchet (C) inside
 * HandshakeResult. The initiator is established after verifying message 2 and creating
 * message 3; the responder after verifying message 3.
 *
 * Rejection rules (every error is a HandshakeError with a code the UI can show):
 *  - "not-verified"      the peer's identity key was not verified by the user (fingerprint check)
 *  - "key-changed"       the peer's verified key changed during the handshake
 *  - "invalid"           wrong version / algorithms / identities / sizes, or a bad ephemeral key
 *  - "bad-signature"     the transcript signature does not verify with the VERIFIED identity key
 *  - "bad-confirmation"  the key-confirmation value does not match
 *  - "stale"             message for another session id, a duplicate, or a message in the wrong
 *                        state. The active attempt is NOT changed, so an old message cannot break it.
 * Any error other than "stale" ends the attempt (state.status = "failed") and wipes its secrets.
 *
 * Not handled here (SessionManager, client side): one active attempt per conversation and
 * remembering session ids that were already used, so a replayed HandshakeInit is not answered.
 * Even if it were answered, the attacker could not finish it: message 3 needs the initiator's
 * signature over a transcript that contains R's fresh ephemeral key and nonce.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import {
  ALGORITHMS,
  CONFIRM_LABEL_INITIATOR,
  CONFIRM_LABEL_RESPONDER,
  HANDSHAKE_NONCE_BYTES,
  HKDF_INFO_CONFIRM,
  HKDF_INFO_ROOT,
  PROTOCOL_VERSION,
  SESSION_ID_BYTES,
  SIG_LABEL_INITIATOR,
  SIG_LABEL_RESPONDER,
} from "./constants.ts";
import { constantTimeEqual, encodeFields, utf8 } from "./encoding.ts";
import { ED25519_SIGNATURE_BYTES, type PeerKeyStore, signWithIdentity, verifyIdentitySignature } from "./identity.ts";
import { X25519_PUBLIC_KEY_BYTES, buildTranscript, transcriptHash } from "./transcript.ts";
import type { Bytes, HandshakeResult, KeyPair, UserId } from "./types.ts";

export const ROOT_KEY_BYTES = 32;
export const CONFIRM_KEY_BYTES = 32;
export const CONFIRMATION_BYTES = 32; // HMAC-SHA256 output

// ---------------------------------------------------------------------------
// Messages (bytes inside crypto-core; base64 only at the network boundary, see protocol/ws.ts)
// ---------------------------------------------------------------------------

export interface HandshakeInit {
  version: string;
  algorithms: Record<string, string>;
  sessionId: Bytes;
  initiatorId: UserId;
  responderId: UserId;
  initiatorEphemeralPublicKey: Bytes;
  initiatorNonce: Bytes;
}

export interface HandshakeResponse {
  sessionId: Bytes;
  responderEphemeralPublicKey: Bytes;
  responderNonce: Bytes;
  responderSignature: Bytes;
  responderConfirmation: Bytes;
}

export interface HandshakeFinish {
  sessionId: Bytes;
  initiatorSignature: Bytes;
  initiatorConfirmation: Bytes;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export type HandshakeErrorCode =
  | "not-verified"
  | "key-changed"
  | "invalid"
  | "bad-signature"
  | "bad-confirmation"
  | "stale";

export class HandshakeError extends Error {
  readonly code: HandshakeErrorCode;
  constructor(code: HandshakeErrorCode, message: string) {
    super(message);
    this.name = "HandshakeError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// State of one handshake attempt (kept in client memory only)
// ---------------------------------------------------------------------------

export type HandshakeStatus = "awaiting-response" | "awaiting-finish" | "done" | "failed";

/** What each side needs to know about itself before a handshake. */
export interface HandshakeContext {
  conversationId: string;
  selfId: UserId;
  identity: KeyPair; // own Ed25519 identity key pair (generated at login, memory only)
  peers: PeerKeyStore; // only VERIFIED peer keys are used
}

export interface InitiatorState {
  role: "initiator";
  status: HandshakeStatus;
  conversationId: string;
  selfId: UserId;
  peerId: UserId;
  identity: KeyPair;
  peers: PeerKeyStore;
  peerIdentityKey: Bytes; // the verified key captured when the attempt started
  sessionId: Bytes;
  ephemeral: KeyPair; // EK_I – private key wiped when the attempt ends
  nonce: Bytes;
}

export interface ResponderState {
  role: "responder";
  status: HandshakeStatus;
  conversationId: string;
  selfId: UserId;
  peerId: UserId;
  peers: PeerKeyStore;
  peerIdentityKey: Bytes;
  sessionId: Bytes;
  transcript: Bytes;
  transcriptHash: Bytes;
  ephemeral: KeyPair; // EK_R – becomes the first ratchet key pair (PDF §7)
  rootKey: Bytes; // handed to the ratchet after message 3 is verified
  confirmKey: Bytes; // wiped when the attempt ends
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function generateEphemeralKeyPair(): KeyPair {
  const privateKey = x25519.utils.randomSecretKey();
  return { publicKey: x25519.getPublicKey(privateKey), privateKey };
}

function requireLength(name: string, value: Bytes, expected: number): void {
  if (!(value instanceof Uint8Array) || value.length !== expected) {
    throw new HandshakeError("invalid", `${name} must be ${expected} bytes`);
  }
}

/** X25519 with checks: rejects malformed public keys and the all-zero (low-order) result. */
function computeDh(ownPrivateKey: Bytes, peerPublicKey: Bytes): Bytes {
  requireLength("ephemeral public key", peerPublicKey, X25519_PUBLIC_KEY_BYTES);
  let dh: Bytes;
  try {
    dh = x25519.getSharedSecret(ownPrivateKey, peerPublicKey);
  } catch {
    throw new HandshakeError("invalid", "invalid ephemeral public key");
  }
  if (dh.every((b) => b === 0)) {
    dh.fill(0);
    throw new HandshakeError("invalid", "invalid ephemeral public key (all-zero shared secret)");
  }
  return dh;
}

/** HKDF bound to the transcript hash, with distinct labels for the two keys. */
function deriveKeys(dh: Bytes, th: Bytes): { rootKey: Bytes; confirmKey: Bytes } {
  return {
    rootKey: hkdf(sha256, dh, th, utf8(HKDF_INFO_ROOT), ROOT_KEY_BYTES),
    confirmKey: hkdf(sha256, dh, th, utf8(HKDF_INFO_CONFIRM), CONFIRM_KEY_BYTES),
  };
}

function signedData(label: string, transcript: Bytes): Bytes {
  return encodeFields([utf8(label), transcript]);
}

function confirmation(confirmKey: Bytes, th: Bytes, label: string): Bytes {
  return hmac(sha256, confirmKey, encodeFields([th, utf8(label)]));
}

function sameAlgorithms(received: Record<string, string>): boolean {
  if (typeof received !== "object" || received === null) return false;
  const expected: Record<string, string> = ALGORITHMS;
  const keys = Object.keys(received);
  return keys.length === Object.keys(expected).length && keys.every((k) => expected[k] === received[k]);
}

/** The peer's verified key must still be the one this attempt started with. */
function requireSameVerifiedKey(peers: PeerKeyStore, peerId: UserId, startedWith: Bytes): void {
  const now = peers.verifiedKey(peerId);
  if (!now || !constantTimeEqual(now, startedWith)) {
    throw new HandshakeError("key-changed", `identity key of ${peerId} changed: verify the fingerprint again`);
  }
}

function sameSession(a: Bytes, b: Bytes): boolean {
  return a instanceof Uint8Array && constantTimeEqual(a, b);
}

function wipeInitiator(state: InitiatorState): void {
  state.ephemeral.privateKey.fill(0);
}

function wipeResponder(state: ResponderState, keepRatchetKeys: boolean): void {
  state.confirmKey.fill(0);
  if (!keepRatchetKeys) {
    state.rootKey.fill(0);
    state.ephemeral.privateKey.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Initiator
// ---------------------------------------------------------------------------

/** Step 1 (I): start a new attempt with a verified peer and create message 1. */
export function startHandshake(
  ctx: HandshakeContext,
  peerId: UserId,
): { state: InitiatorState; message: HandshakeInit } {
  if (peerId === ctx.selfId) throw new HandshakeError("invalid", "cannot start a handshake with yourself");
  const peerIdentityKey = ctx.peers.verifiedKey(peerId);
  if (!peerIdentityKey) {
    throw new HandshakeError("not-verified", `verify the fingerprint of ${peerId} before starting`);
  }

  const state: InitiatorState = {
    role: "initiator",
    status: "awaiting-response",
    conversationId: ctx.conversationId,
    selfId: ctx.selfId,
    peerId,
    identity: ctx.identity,
    peers: ctx.peers,
    peerIdentityKey,
    sessionId: randomBytes(SESSION_ID_BYTES),
    ephemeral: generateEphemeralKeyPair(),
    nonce: randomBytes(HANDSHAKE_NONCE_BYTES),
  };

  const message: HandshakeInit = {
    version: PROTOCOL_VERSION,
    algorithms: { ...ALGORITHMS },
    sessionId: state.sessionId.slice(),
    initiatorId: ctx.selfId,
    responderId: peerId,
    initiatorEphemeralPublicKey: state.ephemeral.publicKey.slice(),
    initiatorNonce: state.nonce.slice(),
  };
  return { state, message };
}

/** Step 3 (I): verify message 2, create message 3. The initiator is then established. */
export function handleResponse(
  state: InitiatorState,
  msg: HandshakeResponse,
): { message: HandshakeFinish; result: HandshakeResult } {
  if (state.status !== "awaiting-response" || !sameSession(msg.sessionId, state.sessionId)) {
    throw new HandshakeError("stale", "response does not belong to the active handshake attempt");
  }

  let dh: Bytes | undefined;
  let confirmKey: Bytes | undefined;
  try {
    requireSameVerifiedKey(state.peers, state.peerId, state.peerIdentityKey);
    requireLength("responder nonce", msg.responderNonce, HANDSHAKE_NONCE_BYTES);
    requireLength("responder signature", msg.responderSignature, ED25519_SIGNATURE_BYTES);
    requireLength("responder confirmation", msg.responderConfirmation, CONFIRMATION_BYTES);
    requireLength("responder ephemeral key", msg.responderEphemeralPublicKey, X25519_PUBLIC_KEY_BYTES);

    const transcript = buildTranscript({
      sessionId: state.sessionId,
      initiatorId: state.selfId,
      responderId: state.peerId,
      initiatorIdentityKey: state.identity.publicKey,
      responderIdentityKey: state.peerIdentityKey,
      initiatorEphemeralKey: state.ephemeral.publicKey,
      responderEphemeralKey: msg.responderEphemeralPublicKey,
      initiatorNonce: state.nonce,
      responderNonce: msg.responderNonce,
    });
    const th = transcriptHash(transcript);

    // 1. R signed exactly this transcript with the identity key we verified.
    if (!verifyIdentitySignature(state.peerIdentityKey, signedData(SIG_LABEL_RESPONDER, transcript), msg.responderSignature)) {
      throw new HandshakeError("bad-signature", "responder signature is invalid");
    }

    // 2. R derived the same keys (proves it knows the EK_R private key).
    dh = computeDh(state.ephemeral.privateKey, msg.responderEphemeralPublicKey);
    const keys = deriveKeys(dh, th);
    confirmKey = keys.confirmKey;
    if (!constantTimeEqual(confirmation(confirmKey, th, CONFIRM_LABEL_RESPONDER), msg.responderConfirmation)) {
      keys.rootKey.fill(0);
      throw new HandshakeError("bad-confirmation", "responder key confirmation is invalid");
    }

    // 3. Message 3: our signature and confirmation over the same transcript.
    const message: HandshakeFinish = {
      sessionId: state.sessionId.slice(),
      initiatorSignature: signWithIdentity(state.identity.privateKey, signedData(SIG_LABEL_INITIATOR, transcript)),
      initiatorConfirmation: confirmation(confirmKey, th, CONFIRM_LABEL_INITIATOR),
    };

    const result: HandshakeResult = {
      role: "initiator",
      sessionId: state.sessionId.slice(),
      conversationId: state.conversationId,
      selfId: state.selfId,
      peerId: state.peerId,
      transcriptHash: th,
      rootKey: keys.rootKey,
      // PDF §7: the initiator generates a NEW ratchet key pair (in ratchet.ts) and sends first.
      peerRatchetPublicKey: msg.responderEphemeralPublicKey.slice(),
    };
    state.status = "done";
    return { message, result };
  } catch (err) {
    state.status = "failed";
    throw err;
  } finally {
    // Temporary secrets are no longer needed in any case.
    dh?.fill(0);
    confirmKey?.fill(0);
    wipeInitiator(state);
  }
}

// ---------------------------------------------------------------------------
// Responder
// ---------------------------------------------------------------------------

/**
 * Step 2 (R): check message 1, create message 2.
 * `from` is the sender the server took from its authenticated session (ws.ts `from` field).
 */
export function handleInit(
  ctx: HandshakeContext,
  from: UserId,
  msg: HandshakeInit,
): { state: ResponderState; message: HandshakeResponse } {
  if (msg.version !== PROTOCOL_VERSION) throw new HandshakeError("invalid", "unsupported protocol version");
  if (!sameAlgorithms(msg.algorithms)) throw new HandshakeError("invalid", "unsupported algorithms");
  if (msg.responderId !== ctx.selfId) throw new HandshakeError("invalid", "handshake is addressed to another user");
  if (msg.initiatorId !== from || from === ctx.selfId) {
    throw new HandshakeError("invalid", "initiator does not match the sender");
  }
  requireLength("session id", msg.sessionId, SESSION_ID_BYTES);
  requireLength("initiator nonce", msg.initiatorNonce, HANDSHAKE_NONCE_BYTES);
  requireLength("initiator ephemeral key", msg.initiatorEphemeralPublicKey, X25519_PUBLIC_KEY_BYTES);

  const peerIdentityKey = ctx.peers.verifiedKey(msg.initiatorId);
  if (!peerIdentityKey) {
    throw new HandshakeError("not-verified", `verify the fingerprint of ${msg.initiatorId} before accepting`);
  }

  const ephemeral = generateEphemeralKeyPair();
  const nonce = randomBytes(HANDSHAKE_NONCE_BYTES);
  let dh: Bytes | undefined;
  try {
    dh = computeDh(ephemeral.privateKey, msg.initiatorEphemeralPublicKey);
    const transcript = buildTranscript({
      sessionId: msg.sessionId,
      initiatorId: msg.initiatorId,
      responderId: ctx.selfId,
      initiatorIdentityKey: peerIdentityKey,
      responderIdentityKey: ctx.identity.publicKey,
      initiatorEphemeralKey: msg.initiatorEphemeralPublicKey,
      responderEphemeralKey: ephemeral.publicKey,
      initiatorNonce: msg.initiatorNonce,
      responderNonce: nonce,
    });
    const th = transcriptHash(transcript);
    const { rootKey, confirmKey } = deriveKeys(dh, th);

    const state: ResponderState = {
      role: "responder",
      status: "awaiting-finish",
      conversationId: ctx.conversationId,
      selfId: ctx.selfId,
      peerId: msg.initiatorId,
      peers: ctx.peers,
      peerIdentityKey,
      sessionId: msg.sessionId.slice(),
      transcript,
      transcriptHash: th,
      ephemeral,
      rootKey,
      confirmKey,
    };
    const message: HandshakeResponse = {
      sessionId: msg.sessionId.slice(),
      responderEphemeralPublicKey: ephemeral.publicKey.slice(),
      responderNonce: nonce.slice(),
      responderSignature: signWithIdentity(ctx.identity.privateKey, signedData(SIG_LABEL_RESPONDER, transcript)),
      responderConfirmation: confirmation(confirmKey, th, CONFIRM_LABEL_RESPONDER),
    };
    return { state, message };
  } catch (err) {
    ephemeral.privateKey.fill(0);
    throw err;
  } finally {
    dh?.fill(0);
  }
}

/** Step 4 (R): verify message 3. The responder is then established. */
export function handleFinish(state: ResponderState, msg: HandshakeFinish): HandshakeResult {
  if (state.status !== "awaiting-finish" || !sameSession(msg.sessionId, state.sessionId)) {
    throw new HandshakeError("stale", "finish does not belong to the active handshake attempt");
  }

  try {
    requireSameVerifiedKey(state.peers, state.peerId, state.peerIdentityKey);
    requireLength("initiator signature", msg.initiatorSignature, ED25519_SIGNATURE_BYTES);
    requireLength("initiator confirmation", msg.initiatorConfirmation, CONFIRMATION_BYTES);

    if (!verifyIdentitySignature(state.peerIdentityKey, signedData(SIG_LABEL_INITIATOR, state.transcript), msg.initiatorSignature)) {
      throw new HandshakeError("bad-signature", "initiator signature is invalid");
    }
    const expected = confirmation(state.confirmKey, state.transcriptHash, CONFIRM_LABEL_INITIATOR);
    if (!constantTimeEqual(expected, msg.initiatorConfirmation)) {
      throw new HandshakeError("bad-confirmation", "initiator key confirmation is invalid");
    }
  } catch (err) {
    state.status = "failed";
    wipeResponder(state, false);
    throw err;
  }

  state.status = "done";
  wipeResponder(state, true);
  return {
    role: "responder",
    sessionId: state.sessionId.slice(),
    conversationId: state.conversationId,
    selfId: state.selfId,
    peerId: state.peerId,
    transcriptHash: state.transcriptHash.slice(),
    rootKey: state.rootKey, // ownership passes to the ratchet
    // PDF §7: the responder keeps its handshake ephemeral key pair as its first ratchet key pair.
    ownRatchetKeyPair: state.ephemeral,
  };
}
