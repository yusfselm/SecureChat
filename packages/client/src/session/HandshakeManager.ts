/**
 * Owner: B – handshake part of the client session layer (PDF §5, §6).
 *
 * Connects crypto-core's handshake functions to the WebSocket messages of @securechat/protocol:
 *  - converts base64 wire payloads <-> bytes (crypto-core only sees bytes)
 *  - keeps ONE active attempt per conversation; ignores stale / duplicate / other-session messages
 *  - remembers session ids it already answered, so a replayed handshake_init is not answered again
 *  - takes the sender from the server's `from` field (set from the authenticated session)
 *  - aborts the active attempt and raises a warning when the peer's identity key changes
 *  - never gets stuck: an attempt that is not finished in time is dropped, and a peer that
 *    starts again (new session id) replaces its own unfinished attempt
 *
 * Everything lives in memory only. No browser APIs, so it runs unchanged in the experiments.
 * SessionManager.ts (shared with C) creates one HandshakeManager, passes the sockets `send`
 * function, and feeds it every incoming handshake_* / identity_key_changed message. When the
 * handshake is established, onEstablished hands the HandshakeResult to the Double Ratchet.
 */
import {
  HandshakeError,
  PeerKeyStore,
  fromBase64,
  handleFinish,
  handleInit,
  handleResponse,
  startHandshake,
  toBase64,
  toHex,
} from "@securechat/crypto-core";
import type {
  HandshakeContext,
  HandshakeErrorCode,
  HandshakeFinish,
  HandshakeInit,
  HandshakeResponse,
  HandshakeResult,
  InitiatorState,
  KeyPair,
  PeerStatus,
  ResponderState,
} from "@securechat/crypto-core";
import type {
  ClientToServer,
  HandshakeFinishPayload,
  HandshakeInitPayload,
  HandshakeResponsePayload,
  ServerToClient,
} from "@securechat/protocol";

export interface HandshakeWarning {
  conversationId: string;
  peerId: string;
  /** Handshake error code, or "malformed" / "timeout" for problems found by this layer. */
  code: HandshakeErrorCode | "malformed" | "timeout";
  message: string;
}

export interface HandshakeManagerOptions {
  selfId: string;
  /** Own Ed25519 identity key pair (new on every client start, memory only). */
  identity: KeyPair;
  /** Peer keys seen/verified in this run. Shared with the UI (fingerprint + Verify). */
  peers: PeerKeyStore;
  /** Sends a message to the server (the server adds `from` and forwards it). */
  send: (message: ClientToServer) => void;
  onEstablished: (result: HandshakeResult) => void;
  onWarning: (warning: HandshakeWarning) => void;
  /** Unfinished attempts are dropped after this time. Default: 15 seconds. */
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 15_000;

type AttemptState =
  | { role: "initiator"; peerId: string; state: InitiatorState }
  | { role: "responder"; peerId: string; state: ResponderState };

type Attempt = AttemptState & { timer: ReturnType<typeof setTimeout> };

// ---- wire <-> bytes ---------------------------------------------------------------------------

function initToWire(m: HandshakeInit): HandshakeInitPayload {
  return {
    version: m.version,
    algorithms: m.algorithms,
    sessionId: toBase64(m.sessionId),
    initiatorId: m.initiatorId,
    responderId: m.responderId,
    initiatorEphemeralPublicKey: toBase64(m.initiatorEphemeralPublicKey),
    initiatorNonce: toBase64(m.initiatorNonce),
  };
}

function initFromWire(p: HandshakeInitPayload): HandshakeInit {
  return {
    version: p.version,
    algorithms: p.algorithms,
    sessionId: fromBase64(p.sessionId),
    initiatorId: p.initiatorId,
    responderId: p.responderId,
    initiatorEphemeralPublicKey: fromBase64(p.initiatorEphemeralPublicKey),
    initiatorNonce: fromBase64(p.initiatorNonce),
  };
}

function responseToWire(m: HandshakeResponse): HandshakeResponsePayload {
  return {
    sessionId: toBase64(m.sessionId),
    responderEphemeralPublicKey: toBase64(m.responderEphemeralPublicKey),
    responderNonce: toBase64(m.responderNonce),
    responderSignature: toBase64(m.responderSignature),
    responderConfirmation: toBase64(m.responderConfirmation),
  };
}

function responseFromWire(p: HandshakeResponsePayload): HandshakeResponse {
  return {
    sessionId: fromBase64(p.sessionId),
    responderEphemeralPublicKey: fromBase64(p.responderEphemeralPublicKey),
    responderNonce: fromBase64(p.responderNonce),
    responderSignature: fromBase64(p.responderSignature),
    responderConfirmation: fromBase64(p.responderConfirmation),
  };
}

function finishToWire(m: HandshakeFinish): HandshakeFinishPayload {
  return {
    sessionId: toBase64(m.sessionId),
    initiatorSignature: toBase64(m.initiatorSignature),
    initiatorConfirmation: toBase64(m.initiatorConfirmation),
  };
}

function finishFromWire(p: HandshakeFinishPayload): HandshakeFinish {
  return {
    sessionId: fromBase64(p.sessionId),
    initiatorSignature: fromBase64(p.initiatorSignature),
    initiatorConfirmation: fromBase64(p.initiatorConfirmation),
  };
}

// ---- manager ----------------------------------------------------------------------------------

export class HandshakeManager {
  private readonly opts: HandshakeManagerOptions;
  private readonly attempts = new Map<string, Attempt>(); // conversationId -> active attempt
  private readonly answeredSessions = new Set<string>(); // hex session ids already used as responder

  constructor(opts: HandshakeManagerOptions) {
    this.opts = opts;
  }

  /** Status shown next to the peer (for VerifyBadge). */
  status(peerId: string): PeerStatus {
    return this.opts.peers.status(peerId);
  }

  /** True while a handshake for this conversation is running. */
  isActive(conversationId: string): boolean {
    return this.attempts.has(conversationId);
  }

  /**
   * The server delivered a peer's identity key (GET /api/keys/identity/:username) or reported
   * identity_key_changed. If a VERIFIED key was replaced, a running handshake with that peer is
   * aborted and a warning is raised – re-verification is required.
   */
  observePeerKey(peerId: string, publicKey: Uint8Array): PeerStatus {
    let status: PeerStatus;
    try {
      status = this.opts.peers.observe(peerId, publicKey);
    } catch (err) {
      this.warn("", peerId, "invalid", err instanceof Error ? err.message : "invalid identity key");
      return this.opts.peers.status(peerId);
    }
    if (status === "key-changed") {
      for (const [conversationId, attempt] of this.attempts) {
        if (attempt.peerId === peerId) this.abort(conversationId);
      }
      this.warn("", peerId, "key-changed", `identity key of ${peerId} changed: verify the fingerprint again`);
    }
    return status;
  }

  /** The user pressed Verify after comparing fingerprints out of band (see Fingerprint.tsx). */
  markVerified(peerId: string, keyTheUserSaw: Uint8Array): void {
    this.opts.peers.markVerified(peerId, keyTheUserSaw);
  }

  /**
   * Start a handshake as initiator. Refuses if the peer is not verified, or while we are
   * answering the peer's handshake. Our own unfinished attempt is replaced (user pressed again).
   */
  start(conversationId: string, peerId: string): boolean {
    if (this.attempts.get(conversationId)?.role === "responder") return false;
    try {
      const { state, message } = startHandshake(this.context(conversationId), peerId);
      this.begin(conversationId, { role: "initiator", peerId, state });
      this.opts.send({ type: "handshake_init", conversationId, payload: initToWire(message) });
      return true;
    } catch (err) {
      this.report(conversationId, peerId, err);
      return false;
    }
  }

  /** Feed every message received from the server. Non-handshake messages are ignored. */
  handleServerMessage(msg: ServerToClient): void {
    if ("from" in msg && msg.from === this.opts.selfId) return; // the relay echoes our own messages
    switch (msg.type) {
      case "handshake_init":
        return this.onInit(msg.conversationId, msg.from, msg.payload);
      case "handshake_response":
        return this.onResponse(msg.conversationId, msg.from, msg.payload);
      case "handshake_finish":
        return this.onFinish(msg.conversationId, msg.from, msg.payload);
      default:
        return;
    }
  }

  /** Forget all attempts and secrets (logout / page close). */
  reset(): void {
    for (const conversationId of [...this.attempts.keys()]) this.abort(conversationId);
    this.answeredSessions.clear();
  }

  // ---- incoming messages ----------------------------------------------------------------------

  private onInit(conversationId: string, from: string, payload: HandshakeInitPayload): void {
    let message: HandshakeInit;
    try {
      message = initFromWire(payload);
    } catch {
      return this.warn(conversationId, from, "malformed", "handshake_init could not be decoded");
    }

    // A replayed init of a session we already answered is never answered again.
    const sessionHex = toHex(message.sessionId);
    if (this.answeredSessions.has(sessionHex)) return; // stale

    // Both users started at the same time: the attempt of the smaller user id wins on both sides.
    const active = this.attempts.get(conversationId);
    if (active?.role === "initiator" && this.opts.selfId < from) return;

    try {
      const { state, message: reply } = handleInit(this.context(conversationId), from, message);
      this.answeredSessions.add(sessionHex);
      // Replaces an unfinished attempt: the peer has given up on it and started again.
      this.begin(conversationId, { role: "responder", peerId: from, state });
      this.opts.send({ type: "handshake_response", conversationId, payload: responseToWire(reply) });
    } catch (err) {
      this.report(conversationId, from, err);
    }
  }

  private onResponse(conversationId: string, from: string, payload: HandshakeResponsePayload): void {
    const attempt = this.attempts.get(conversationId);
    if (!attempt || attempt.role !== "initiator" || attempt.peerId !== from) return; // stale
    try {
      const { message, result } = handleResponse(attempt.state, responseFromWire(payload));
      this.forget(conversationId);
      this.opts.send({ type: "handshake_finish", conversationId, payload: finishToWire(message) });
      this.opts.onEstablished(result);
    } catch (err) {
      this.finishFailedAttempt(conversationId, attempt, err);
    }
  }

  private onFinish(conversationId: string, from: string, payload: HandshakeFinishPayload): void {
    const attempt = this.attempts.get(conversationId);
    if (!attempt || attempt.role !== "responder" || attempt.peerId !== from) return; // stale
    try {
      const result = handleFinish(attempt.state, finishFromWire(payload));
      this.forget(conversationId);
      this.opts.onEstablished(result);
    } catch (err) {
      this.finishFailedAttempt(conversationId, attempt, err);
    }
  }

  // ---- helpers --------------------------------------------------------------------------------

  private context(conversationId: string): HandshakeContext {
    return {
      conversationId,
      selfId: this.opts.selfId,
      identity: this.opts.identity,
      peers: this.opts.peers,
    };
  }

  /** "stale" does not end the attempt (crypto-core leaves it unchanged); everything else does. */
  private finishFailedAttempt(conversationId: string, attempt: Attempt, err: unknown): void {
    if (!(err instanceof HandshakeError) || err.code !== "stale") this.abort(conversationId);
    this.report(conversationId, attempt.peerId, err);
  }

  /** Make this the active attempt of the conversation (at most one) and start its timer. */
  private begin(conversationId: string, attempt: AttemptState): void {
    this.abort(conversationId);
    const timer = setTimeout(() => {
      this.abort(conversationId);
      this.warn(conversationId, attempt.peerId, "timeout", `${attempt.peerId} did not finish the key exchange`);
    }, this.opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    this.attempts.set(conversationId, { ...attempt, timer });
  }

  /** Remove a finished attempt. Its keys now belong to the HandshakeResult, so nothing is wiped. */
  private forget(conversationId: string): void {
    const attempt = this.attempts.get(conversationId);
    if (attempt) clearTimeout(attempt.timer);
    this.attempts.delete(conversationId);
  }

  /** Drop an unfinished attempt and wipe its secrets. */
  private abort(conversationId: string): void {
    const attempt = this.attempts.get(conversationId);
    if (!attempt) return;
    if (attempt.role === "initiator") {
      attempt.state.ephemeral.privateKey.fill(0);
    } else {
      attempt.state.confirmKey.fill(0);
      attempt.state.rootKey.fill(0);
      attempt.state.ephemeral.privateKey.fill(0);
    }
    this.forget(conversationId);
  }

  private report(conversationId: string, peerId: string, err: unknown): void {
    if (err instanceof HandshakeError) {
      if (err.code === "stale") return; // old/duplicate message: ignored silently
      this.warn(conversationId, peerId, err.code, err.message);
    } else {
      this.warn(conversationId, peerId, "malformed", "handshake message could not be processed");
    }
  }

  private warn(conversationId: string, peerId: string, code: HandshakeWarning["code"], message: string): void {
    this.opts.onWarning({ conversationId, peerId, code, message });
  }
}
