/**
 * Owner: C
 * Spec: PDF §7 "Double Ratchet and message protection", §8 "Forward secrecy"
 *       Signal Double Ratchet spec §3 (classical, no header encryption, no out-of-order support)
 *
 * TODO:
 *  - RatchetState: DHs, DHr, RK, CKs, CKr, Ns, Nr, PN (+ session metadata)
 *  - initInitiator(result: HandshakeResult) / initResponder(result: HandshakeResult)
 *  - encrypt(state, plaintext) -> EncryptedPacket       (uses packet.ts)
 *  - decrypt(state, packet) -> plaintext
 *      * work on a COPY of the state; commit only after successful authentication
 *      * DH ratchet step when a new ratchet public key arrives
 *      * reject replays, other sessions, unsupported out-of-order messages
 *  - Delete used message keys, obsolete chain keys and replaced DH private keys
 *  - exportStateSnapshot(state): for the forward-secrecy experiment ONLY (never logged/sent)
 */
import {
  KEY_LEN,
  assertLength,
  bytesEqual,
  fromBase64,
  kdfChain,
  kdfRoot,
  toBase64,
  toHex,
  wipe,
} from "./kdf.js";
import {
  DH_PUBLIC_LEN,
  MAX_COUNTER,
  MAX_PLAINTEXT_BYTES,
  assemblePacket,
  buildAssociatedData,
  decodePacket,
  encodeHeader,
  openMessage,
  sealMessage,
} from "./packet.js";

const subtle = (globalThis as unknown as { crypto: { subtle: any } }).crypto.subtle;
const utf8 = new TextEncoder();

export const MAX_SKIP = 100;
export const MAX_STORED_SKIPPED = 1000;
const MAX_AD_LEN = 256;
const PKCS8_X25519_LEN = 48;

export class ReplayError extends Error {
  constructor(message = "message was already received") {
    super(message);
    this.name = "ReplayError";
  }
}
export class TooManySkippedError extends Error {
  constructor(message = "message skips too far ahead") {
    super(message);
    this.name = "TooManySkippedError";
  }
}
export class StateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StateError";
  }
}

/* ------------------------------------------------------------------ */
/* X25519                                                              */
/* ------------------------------------------------------------------ */

/** publicKey: 32 raw bytes. privateKey: PKCS#8 DER (48 bytes), because WebCrypto cannot import raw X25519 private keys. */
export interface X25519KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}
type CryptoKey = any;
type CryptoKeyPair = { publicKey: CryptoKey; privateKey: CryptoKey };
export async function generateKeyPair(): Promise<X25519KeyPair> {
  const pair = (await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  return {
    publicKey: new Uint8Array(await subtle.exportKey("raw", pair.publicKey)),
    privateKey: new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey)),
  };
}
type BufferSource = ArrayBufferView | ArrayBuffer;
export async function diffieHellman(privateKey: Uint8Array, remotePublicKey: Uint8Array): Promise<Uint8Array> {
  assertLength("remotePublicKey", remotePublicKey, DH_PUBLIC_LEN);
  const priv = await subtle.importKey("pkcs8", privateKey as BufferSource, { name: "X25519" }, false, ["deriveBits"]);
  const pub = await subtle.importKey("raw", remotePublicKey as BufferSource, { name: "X25519" }, false, []);
  const out = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, priv, 256));
  if (out.every((b) => b === 0)) throw new Error("invalid Diffie-Hellman output");
  return out;
}

function base64UrlToBytes(s: string): Uint8Array {
  const padded = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  return fromBase64(padded);
}

async function publicKeyOf(privateKey: Uint8Array): Promise<Uint8Array> {
  const key = await subtle.importKey("pkcs8", privateKey as BufferSource, { name: "X25519" }, true, ["deriveBits"]);
  const jwk = await subtle.exportKey("jwk", key);
  if (typeof jwk.x !== "string") throw new StateError("cannot derive public key");
  return base64UrlToBytes(jwk.x);
}

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

interface RatchetState {
  rootKey: Uint8Array;
  dhs: X25519KeyPair; // our current ratchet key pair
  dhr: Uint8Array; // peer's current ratchet public key
  cks: Uint8Array | null; // sending chain key
  ckr: Uint8Array | null; // receiving chain key
  ns: number; // messages sent in the current sending chain
  nr: number; // messages received in the current receiving chain
  pn: number; // length of our previous sending chain
  skipped: Map<string, Uint8Array>; // "<hex dhr>:<n>" -> message key, for out-of-order delivery
  ad: Uint8Array; // session associated data
}

const copy = (b: Uint8Array): Uint8Array => b.slice();

function cloneState(s: RatchetState): RatchetState {
  return {
    rootKey: copy(s.rootKey),
    dhs: { publicKey: copy(s.dhs.publicKey), privateKey: copy(s.dhs.privateKey) },
    dhr: copy(s.dhr),
    cks: s.cks && copy(s.cks),
    ckr: s.ckr && copy(s.ckr),
    ns: s.ns,
    nr: s.nr,
    pn: s.pn,
    skipped: new Map([...s.skipped].map(([k, v]) => [k, copy(v)])),
    ad: copy(s.ad),
  };
}

function wipeState(s: RatchetState): void {
  wipe(s.rootKey, s.dhs.privateKey, s.cks, s.ckr);
  for (const mk of s.skipped.values()) wipe(mk);
  s.skipped.clear();
}

const skippedId = (dh: Uint8Array, n: number): string => `${toHex(dh)}:${n}`;

/* ------------------------------------------------------------------ */
/* Ratchet steps (all operate on a private copy of the state)          */
/* ------------------------------------------------------------------ */

async function dhRatchetStep(s: RatchetState, newRemote: Uint8Array): Promise<void> {
  s.pn = s.ns;
  s.ns = 0;
  s.nr = 0;
  s.dhr = copy(newRemote);

  const dhIn = await diffieHellman(s.dhs.privateKey, s.dhr);
  const recv = await kdfRoot(s.rootKey, dhIn);
  wipe(dhIn, s.rootKey, s.ckr);
  s.rootKey = recv.rootKey;
  s.ckr = recv.chainKey;

  wipe(s.dhs.privateKey);
  s.dhs = await generateKeyPair();

  const dhOut = await diffieHellman(s.dhs.privateKey, s.dhr);
  const send = await kdfRoot(s.rootKey, dhOut);
  wipe(dhOut, s.rootKey, s.cks);
  s.rootKey = send.rootKey;
  s.cks = send.chainKey;
}

async function skipMessageKeys(s: RatchetState, until: number): Promise<void> {
  if (!s.ckr || until <= s.nr) return;
  if (until - s.nr > MAX_SKIP) throw new TooManySkippedError();
  while (s.nr < until) {
    const step = await kdfChain(s.ckr);
    wipe(s.ckr);
    s.ckr = step.chainKey;
    s.skipped.set(skippedId(s.dhr, s.nr), step.messageKey);
    s.nr++;
  }
  while (s.skipped.size > MAX_STORED_SKIPPED) {
    const oldest = s.skipped.keys().next().value as string;
    wipe(s.skipped.get(oldest));
    s.skipped.delete(oldest);
  }
}

async function encryptStep(s: RatchetState, plaintext: Uint8Array): Promise<Uint8Array> {
  if (plaintext.length > MAX_PLAINTEXT_BYTES) throw new RangeError("plaintext too large");
  if (!s.cks) throw new StateError("no sending chain");
  if (s.ns >= MAX_COUNTER) throw new StateError("sending chain exhausted");

  const step = await kdfChain(s.cks);
  wipe(s.cks);
  s.cks = step.chainKey;
  const n = s.ns++;

  const headerBytes = encodeHeader({ dhPublic: s.dhs.publicKey, pn: s.pn, n });
  const ad = buildAssociatedData(s.ad, headerBytes);
  try {
    const { nonce, ciphertext } = await sealMessage(step.messageKey, plaintext, ad);
    return assemblePacket(headerBytes, nonce, ciphertext);
  } finally {
    wipe(step.messageKey);
  }
}

async function decryptStep(s: RatchetState, packet: Uint8Array): Promise<Uint8Array> {
  const { header, headerBytes, nonce, ciphertext } = decodePacket(packet);
  const ad = buildAssociatedData(s.ad, headerBytes);

  // Out-of-order message whose key we saved earlier.
  const id = skippedId(header.dhPublic, header.n);
  const saved = s.skipped.get(id);
  if (saved) {
    const plaintext = await openMessage(saved, nonce, ciphertext, ad);
    wipe(saved);
    s.skipped.delete(id);
    return plaintext;
  }

  // New ratchet key from the peer: finish the old receiving chain, then take a DH step.
  if (!bytesEqual(header.dhPublic, s.dhr)) {
    await skipMessageKeys(s, header.pn);
    await dhRatchetStep(s, header.dhPublic);
  }

  if (header.n < s.nr) throw new ReplayError();
  await skipMessageKeys(s, header.n);
  if (!s.ckr) throw new StateError("no receiving chain");

  const step = await kdfChain(s.ckr);
  wipe(s.ckr);
  s.ckr = step.chainKey;
  s.nr++;
  try {
    return await openMessage(step.messageKey, nonce, ciphertext, ad);
  } finally {
    wipe(step.messageKey);
  }
}

/* ------------------------------------------------------------------ */
/* Public class                                                        */
/* ------------------------------------------------------------------ */

/**
 * What B's handshake must hand over once both sides are authenticated and the keys are confirmed.
 * The ownKeyPair private key is CONSUMED (zeroed) by the init functions.
 */
export interface RatchetInit {
  /** 32-byte secret derived by the handshake (X25519 + HKDF). Becomes the first root key. */
  sharedSecret: Uint8Array;
  /** This side's ephemeral X25519 key pair from the handshake. */
  ownKeyPair: X25519KeyPair;
  /** The peer's ephemeral X25519 public key from the handshake. */
  remotePublicKey: Uint8Array;
  /** Bound into every message: use the handshake transcript hash (both identities, both ephemerals). */
  associatedData: Uint8Array;
}

export interface RatchetSnapshot {
  v: 1;
  rootKey: string;
  dhsPublic: string;
  dhsPrivate: string;
  dhr: string;
  cks: string | null;
  ckr: string | null;
  ns: number;
  nr: number;
  pn: number;
  skipped: Array<[string, string]>;
  ad: string;
}

function checkInit(init: RatchetInit): void {
  assertLength("sharedSecret", init.sharedSecret, KEY_LEN);
  assertLength("ownKeyPair.publicKey", init.ownKeyPair.publicKey, DH_PUBLIC_LEN);
  assertLength("ownKeyPair.privateKey", init.ownKeyPair.privateKey, PKCS8_X25519_LEN);
  assertLength("remotePublicKey", init.remotePublicKey, DH_PUBLIC_LEN);
  if (init.associatedData.length === 0 || init.associatedData.length > MAX_AD_LEN) {
    throw new RangeError(`associatedData must be 1..${MAX_AD_LEN} bytes`);
  }
}

export class DoubleRatchet {
  private state: RatchetState;
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(state: RatchetState) {
    this.state = state;
  }

  /**
   * The side that starts the conversation. Both sides can send immediately after their init.
   * Alice: chain keys come from DH(own handshake key, peer handshake key); her handshake key stays
   * her ratchet key until the first reply arrives.
   */
  static async initiator(init: RatchetInit): Promise<DoubleRatchet> {
    checkInit(init);
    const dh = await diffieHellman(init.ownKeyPair.privateKey, init.remotePublicKey);
    const first = await kdfRoot(init.sharedSecret, dh);
    const state: RatchetState = {
      rootKey: first.rootKey,
      dhs: { publicKey: copy(init.ownKeyPair.publicKey), privateKey: copy(init.ownKeyPair.privateKey) },
      dhr: copy(init.remotePublicKey),
      cks: first.chainKey,
      ckr: null,
      ns: 0,
      nr: 0,
      pn: 0,
      skipped: new Map(),
      ad: copy(init.associatedData),
    };
    wipe(dh, init.ownKeyPair.privateKey);
    return new DoubleRatchet(state);
  }

  /**
   * The side that answers. It derives the same first chain as the initiator (as its receiving chain),
   * then immediately takes a DH step with a fresh key so it can send without waiting.
   */
  static async responder(init: RatchetInit): Promise<DoubleRatchet> {
    checkInit(init);
    const dh = await diffieHellman(init.ownKeyPair.privateKey, init.remotePublicKey);
    const first = await kdfRoot(init.sharedSecret, dh);
    const fresh = await generateKeyPair();
    const dh2 = await diffieHellman(fresh.privateKey, init.remotePublicKey);
    const second = await kdfRoot(first.rootKey, dh2);
    const state: RatchetState = {
      rootKey: second.rootKey,
      dhs: fresh,
      dhr: copy(init.remotePublicKey),
      cks: second.chainKey,
      ckr: first.chainKey,
      ns: 0,
      nr: 0,
      pn: 0,
      skipped: new Map(),
      ad: copy(init.associatedData),
    };
    wipe(dh, dh2, first.rootKey, init.ownKeyPair.privateKey);
    return new DoubleRatchet(state);
  }

  /** Runs jobs one after another, even if callers do not await each other. */
  private enqueue<T>(job: () => Promise<T>): Promise<T> {
    const run = this.queue.then(job);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private commit(next: RatchetState): void {
    const old = this.state;
    this.state = next;
    wipeState(old); // key deletion: nothing from the previous state survives
  }

  /** Returns one wire packet. If anything fails, the ratchet state is unchanged. */
  encrypt(plaintext: Uint8Array): Promise<Uint8Array> {
    return this.enqueue(async () => {
      const next = cloneState(this.state);
      try {
        const packet = await encryptStep(next, plaintext);
        this.commit(next);
        return packet;
      } catch (err) {
        wipeState(next);
        throw err;
      }
    });
  }

  /**
   * Returns the plaintext of an authentic, fresh packet. For anything else it throws
   * (PacketFormatError, AuthenticationError, ReplayError, TooManySkippedError)
   * and the ratchet state is left exactly as it was.
   */
  decrypt(packet: Uint8Array): Promise<Uint8Array> {
    return this.enqueue(async () => {
      const next = cloneState(this.state);
      try {
        const plaintext = await decryptStep(next, packet);
        this.commit(next); // commit only after the AEAD tag verified
        return plaintext;
      } catch (err) {
        wipeState(next);
        throw err;
      }
    });
  }

  /** JSON-safe copy of the state, to be sealed with sealState() before it is stored. */
  snapshot(): Promise<RatchetSnapshot> {
    return this.enqueue(async () => {
      const s = this.state;
      return {
        v: 1,
        rootKey: toBase64(s.rootKey),
        dhsPublic: toBase64(s.dhs.publicKey),
        dhsPrivate: toBase64(s.dhs.privateKey),
        dhr: toBase64(s.dhr),
        cks: s.cks && toBase64(s.cks),
        ckr: s.ckr && toBase64(s.ckr),
        ns: s.ns,
        nr: s.nr,
        pn: s.pn,
        skipped: [...s.skipped].map(([k, v]): [string, string] => [k, toBase64(v)]),
        ad: toBase64(s.ad),
      };
    });
  }

  /** Rebuilds a ratchet from stored data. Everything is validated; bad data throws StateError. */
  static async restore(data: unknown): Promise<DoubleRatchet> {
    return new DoubleRatchet(await parseSnapshot(data));
  }

  /** Zeroes all key material. The instance is unusable afterwards. */
  destroy(): Promise<void> {
    return this.enqueue(async () => {
      wipeState(this.state);
      this.state.ad = new Uint8Array(0);
    });
  }
}

/* ------------------------------------------------------------------ */
/* Snapshot validation                                                 */
/* ------------------------------------------------------------------ */

function bad(what: string): never {
  throw new StateError(`stored ratchet state is invalid: ${what}`);
}

function b64Field(obj: Record<string, unknown>, name: string, length?: number): Uint8Array {
  const value = obj[name];
  if (typeof value !== "string") bad(name);
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(value);
  } catch {
    return bad(name);
  }
  if (length !== undefined && bytes.length !== length) bad(name);
  return bytes;
}

function optionalKey(obj: Record<string, unknown>, name: string): Uint8Array | null {
  return obj[name] === null ? null : b64Field(obj, name, KEY_LEN);
}

function counterField(obj: Record<string, unknown>, name: string): number {
  const v = obj[name];
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > MAX_COUNTER) bad(name);
  return v;
}

async function parseSnapshot(data: unknown): Promise<RatchetState> {
  if (typeof data !== "object" || data === null || Array.isArray(data)) bad("not an object");
  const o = data as Record<string, unknown>;
  if (o.v !== 1) bad("unknown version");

  const dhs: X25519KeyPair = {
    publicKey: b64Field(o, "dhsPublic", DH_PUBLIC_LEN),
    privateKey: b64Field(o, "dhsPrivate", PKCS8_X25519_LEN),
  };
  let derived: Uint8Array;
  try {
    derived = await publicKeyOf(dhs.privateKey);
  } catch {
    return bad("dhsPrivate");
  }
  if (!bytesEqual(derived, dhs.publicKey)) bad("ratchet key pair does not match");

  const ad = b64Field(o, "ad");
  if (ad.length === 0 || ad.length > MAX_AD_LEN) bad("ad");

  const rawSkipped = o.skipped;
  if (!Array.isArray(rawSkipped) || rawSkipped.length > MAX_STORED_SKIPPED) bad("skipped");
  const skipped = new Map<string, Uint8Array>();
  for (const entry of rawSkipped) {
    if (!Array.isArray(entry) || entry.length !== 2) bad("skipped entry");
    const [id, key] = entry as [unknown, unknown];
    if (typeof id !== "string" || !/^[0-9a-f]{64}:\d{1,10}$/.test(id)) bad("skipped id");
    skipped.set(id, b64Field({ k: key }, "k", KEY_LEN));
  }

  const state: RatchetState = {
    rootKey: b64Field(o, "rootKey", KEY_LEN),
    dhs,
    dhr: b64Field(o, "dhr", DH_PUBLIC_LEN),
    cks: optionalKey(o, "cks"),
    ckr: optionalKey(o, "ckr"),
    ns: counterField(o, "ns"),
    nr: counterField(o, "nr"),
    pn: counterField(o, "pn"),
    skipped,
    ad,
  };
  return state;
}

/* ------------------------------------------------------------------ */
/* Encrypting the state at rest (experiment 07: state integrity)       */
/* ------------------------------------------------------------------ */

const STATE_BLOB_VERSION = 1;
const STATE_IV_LEN = 12;

/** AES-256-GCM key for sealing stored state. Non-extractable by default, so it can live in IndexedDB. */
export function generateStateKey(extractable = false): Promise<CryptoKey> {
  return subtle.generateKey({ name: "AES-GCM", length: 256 }, extractable, ["encrypt", "decrypt"]);
}

function stateAd(context: string): Uint8Array {
  return utf8.encode(`SecureChat/v1/ratchet-state\0${context}`);
}

/**
 * Encrypts and authenticates a snapshot. `context` (e.g. `${userId}:${conversationId}`) is bound
 * into the tag, so a blob copied to another conversation does not open.
 * Note: this detects modification and swapping, but not rollback to an older valid blob.
 */
export async function sealState(snapshot: RatchetSnapshot, key: CryptoKey, context: string): Promise<string> {
  const iv = (
  globalThis as unknown as {
    crypto: { getRandomValues: <T extends ArrayBufferView>(array: T) => T };
  }
).crypto.getRandomValues(new Uint8Array(STATE_IV_LEN));
 // fresh random IV per save
  const ct = new Uint8Array(
    await subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: stateAd(context) as BufferSource, tagLength: 128 },
      key,
      utf8.encode(JSON.stringify(snapshot)) as BufferSource,
    ),
  );
  const blob = new Uint8Array(1 + iv.length + ct.length);
  blob[0] = STATE_BLOB_VERSION;
  blob.set(iv, 1);
  blob.set(ct, 1 + iv.length);
  return toBase64(blob);
}

/** Verifies and decrypts a sealed blob. Feed the result to DoubleRatchet.restore(). */
export async function openState(blob: string, key: CryptoKey, context: string): Promise<unknown> {
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(blob);
  } catch {
    throw new StateError("stored state is corrupted");
  }
  if (bytes.length < 1 + STATE_IV_LEN + 16 || bytes[0] !== STATE_BLOB_VERSION) {
    throw new StateError("stored state is corrupted");
  }
  try {
    const pt = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: bytes.slice(1, 1 + STATE_IV_LEN) as BufferSource,
        additionalData: stateAd(context) as BufferSource,
        tagLength: 128,
      },
      key,
      bytes.slice(1 + STATE_IV_LEN) as BufferSource,
    );
    return JSON.parse(new TextDecoder().decode(pt));
  } catch {
    throw new StateError("stored state failed authentication");
  }
}