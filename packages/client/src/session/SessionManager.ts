/**
 * Owners: B (identity keys, verification, handshake) + C (chat messages)
 * Glue between crypto-core, the server API and the UI:
 *  - holds identity key pair, verified peer keys, active handshake and ratchet state IN MEMORY ONLY
 *    (never localStorage / sessionStorage / IndexedDB)
 *  - routes incoming handshake_* messages to HandshakeManager and chat_message to onChatMessage (C)
 *  - stops the conversation and raises a warning on identity key change (PDF §5)
 *
 * It does not open connections itself. The caller passes in functions from A's api/client.ts and
 * ws/socket.ts, so the same class also runs in tests. Usage after login:
 *
 *   const sessions = new SessionManager({ selfId, send, publishIdentityKey, fetchIdentityKey, ... });
 *   // connect the WebSocket, pass every message to sessions.handleServerMessage(msg), then:
 *   await sessions.publishKey();
 *   await sessions.loadPeer("bob");                 // show <Fingerprint>, user compares
 *   sessions.markVerified("bob", keyOnTheScreen);   // user pressed Verify
 *   await sessions.startSession(conversationId, "bob");
 */
import { PeerKeyStore, fromBase64, generateIdentityKeyPair, toBase64 } from "@securechat/crypto-core";
import type { DoubleRatchet, HandshakeResult, KeyPair, PeerStatus } from "@securechat/crypto-core";
import type { ClientToServer, ServerToClient } from "@securechat/protocol";
import { HandshakeManager } from "./HandshakeManager.ts";
import type { HandshakeWarning } from "./HandshakeManager.ts";
import { createRatchet } from "./ratchetInit.ts";

export type SessionStatus =
  | "none" // no session yet
  | "connecting" // handshake running
  | "established" // messages can be sent and received
  | "stopped"; // identity key changed or setup failed: verify / start again before chatting

export type ChatMessage = Extract<ServerToClient, { type: "chat_message" }>;

export interface SessionManagerOptions {
  selfId: string;
  /** Sends a message over the WebSocket (A: ws/socket.ts). */
  send: (message: ClientToServer) => void;
  /** PUT /api/keys/identity with a base64 public key (A: api/client.ts). */
  publishIdentityKey: (publicKeyBase64: string) => Promise<void>;
  /** GET /api/keys/identity/:username, returns the base64 public key (A: api/client.ts). */
  fetchIdentityKey: (username: string) => Promise<string>;
  /** Something the UI shows has changed: render again. */
  onChange: () => void;
  onWarning: (warning: HandshakeWarning) => void;
  /** C: decrypt and show the message. Only called while the session is established. */
  onChatMessage?: (message: ChatMessage, ratchet: Promise<DoubleRatchet>) => void;
  handshakeTimeoutMs?: number;
}

interface Session {
  peerId: string;
  sessionId: Uint8Array;
  /** A promise, so a message that arrives while the ratchet is being created simply waits for it. */
  ratchet: Promise<DoubleRatchet>;
}

export class SessionManager {
  private readonly opts: SessionManagerOptions;
  private readonly identity: KeyPair = generateIdentityKeyPair(); // new on every client start
  private readonly peers = new PeerKeyStore();
  private readonly handshakes: HandshakeManager;
  private readonly sessions = new Map<string, Session>(); // conversationId -> session
  private readonly stopped = new Set<string>(); // conversationIds
  private readonly lastFetch = new Map<string, number>(); // peerId -> number of the newest request
  private closed = false;

  constructor(opts: SessionManagerOptions) {
    this.opts = opts;
    this.handshakes = new HandshakeManager({
      selfId: opts.selfId,
      identity: this.identity,
      peers: this.peers,
      send: opts.send,
      onEstablished: (result) => this.onEstablished(result),
      onWarning: (warning) => {
        opts.onWarning(warning);
        opts.onChange();
      },
      timeoutMs: opts.handshakeTimeoutMs,
    });
  }

  // ---- identity keys and verification (B) -------------------------------------------------------

  /** Own public key, for the fingerprint on the screen. */
  get ownPublicKey(): Uint8Array {
    return this.identity.publicKey.slice();
  }

  /** Upload the public key. The private key never leaves this object. */
  async publishKey(): Promise<void> {
    await this.opts.publishIdentityKey(toBase64(this.identity.publicKey));
  }

  /** Ask the server for the peer's current key. The answer is not trusted until the user verifies it. */
  async loadPeer(peerId: string): Promise<PeerStatus> {
    const request = (this.lastFetch.get(peerId) ?? 0) + 1;
    this.lastFetch.set(peerId, request);

    const publicKey = fromBase64(await this.opts.fetchIdentityKey(peerId));
    // Ignore the answer if a newer request is running (answers can arrive in a different order).
    if (this.closed || this.lastFetch.get(peerId) !== request) return this.peers.status(peerId);

    const status = this.handshakes.observePeerKey(peerId, publicKey);
    if (status === "key-changed") this.stopSessionsWith(peerId);
    this.opts.onChange();
    return status;
  }

  peerStatus(peerId: string): PeerStatus {
    return this.peers.status(peerId);
  }

  /** Key to show as fingerprint (verified or not). */
  peerPublicKey(peerId: string): Uint8Array | undefined {
    return this.peers.knownKey(peerId);
  }

  /** User pressed Verify. Throws if the key changed after it was shown. */
  markVerified(peerId: string, keyTheUserSaw: Uint8Array): void {
    this.handshakes.markVerified(peerId, keyTheUserSaw);
    this.opts.onChange();
  }

  // ---- session setup (B) ------------------------------------------------------------------------

  /** Start the handshake as initiator. Returns false if the peer is not verified. */
  async startSession(conversationId: string, peerId: string): Promise<boolean> {
    await this.loadPeer(peerId); // the peer may have restarted since we verified it
    const started = this.handshakes.start(conversationId, peerId);
    this.opts.onChange();
    return started;
  }

  sessionStatus(conversationId: string): SessionStatus {
    if (this.handshakes.isActive(conversationId)) return "connecting";
    if (this.sessions.has(conversationId)) return "established";
    return this.stopped.has(conversationId) ? "stopped" : "none";
  }

  /** Session id and ratchet for sending (C). Undefined unless the session is established. */
  getSession(conversationId: string): { sessionId: Uint8Array; ratchet: Promise<DoubleRatchet> } | undefined {
    const session = this.sessions.get(conversationId);
    return session && { sessionId: session.sessionId.slice(), ratchet: session.ratchet };
  }

  /** Pass every message from the WebSocket here. */
  handleServerMessage(msg: ServerToClient): void {
    if (this.closed) return;
    switch (msg.type) {
      case "handshake_init":
      case "handshake_response":
      case "handshake_finish":
        this.handshakes.handleServerMessage(msg);
        this.opts.onChange();
        return;
      case "identity_key_changed":
        void this.onIdentityKeyChanged(msg.username);
        return;
      case "chat_message": {
        const session = this.sessions.get(msg.conversationId);
        // The relay also echoes our own messages; other senders have no session here.
        if (!session || msg.from !== session.peerId) return;
        this.opts.onChatMessage?.(msg, session.ratchet);
        return;
      }
      default:
        return; // presence and error messages are handled by the UI
    }
  }

  /** Logout: forget every key and session. Create a new SessionManager after the next login. */
  close(): void {
    this.closed = true;
    this.handshakes.reset();
    for (const conversationId of [...this.sessions.keys()]) this.removeSession(conversationId);
    this.stopped.clear();
    this.peers.clear();
    this.identity.privateKey.fill(0);
  }

  // ---- helpers ----------------------------------------------------------------------------------

  private onEstablished(result: HandshakeResult): void {
    const { conversationId, peerId } = result;
    this.removeSession(conversationId); // a new session replaces the old one
    const session: Session = { peerId, sessionId: result.sessionId.slice(), ratchet: createRatchet(result) };
    this.sessions.set(conversationId, session);
    this.stopped.delete(conversationId);

    session.ratchet.catch(() => {
      if (this.sessions.get(conversationId) !== session) return;
      this.stopSession(conversationId);
      this.opts.onWarning({ conversationId, peerId, code: "invalid", message: "message keys could not be created" });
      this.opts.onChange();
    });
    this.opts.onChange();
  }

  private async onIdentityKeyChanged(username: string): Promise<void> {
    if (username === this.opts.selfId || !this.peers.knownKey(username)) return; // nothing shown or verified yet
    try {
      await this.loadPeer(username);
    } catch {
      // We know the key was replaced but cannot see the new one: do not keep chatting.
      if (this.closed) return;
      this.stopSessionsWith(username);
      this.opts.onWarning({
        conversationId: "",
        peerId: username,
        code: "malformed",
        message: `the new identity key of ${username} could not be loaded`,
      });
      this.opts.onChange();
    }
  }

  private stopSessionsWith(peerId: string): void {
    for (const [conversationId, session] of [...this.sessions]) {
      if (session.peerId === peerId) this.stopSession(conversationId);
    }
  }

  private stopSession(conversationId: string): void {
    this.removeSession(conversationId);
    this.stopped.add(conversationId);
  }

  private removeSession(conversationId: string): void {
    const session = this.sessions.get(conversationId);
    if (!session) return;
    this.sessions.delete(conversationId);
    session.ratchet.then((ratchet) => ratchet.destroy()).catch(() => undefined); // wipe the ratchet keys
  }
}
