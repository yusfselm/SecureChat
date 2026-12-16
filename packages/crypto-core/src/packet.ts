/**
 * Owner: C
 * Spec: PDF §7 "Message protection"
 *
 * TODO:
 *  - encodeAssociatedData(header: PacketHeader): Bytes
 *      (conversationId, sessionId, sender, receiver, ratchet public key, PN, N – length-prefixed, see encoding.ts)
 *  - sealPacket(messageKey, header, plaintext): EncryptedPacket   (AES-256-GCM)
 *  - openPacket(messageKey, packet): plaintext | throws           (never returns unauthenticated data)
 *  - Nonce policy: derived together with the AES key from the one-time message key (kdf.ts)
 */
import { concat, kdfMessage, wipe, assertLength, KEY_LEN } from "./kdf.js";

const subtle = (globalThis as unknown as { crypto: { subtle: any } }).crypto.subtle;

export const PACKET_VERSION = 0x01;
export const PACKET_TYPE_MESSAGE = 0x01;
export const DH_PUBLIC_LEN = 32;
export const NONCE_LEN = 12;
export const TAG_LEN = 16;
export const HEADER_LEN = 1 + 1 + DH_PUBLIC_LEN + 4 + 4; // 42
export const MAX_PLAINTEXT_BYTES = 16 * 1024;
export const MIN_PACKET_LEN = HEADER_LEN + NONCE_LEN + TAG_LEN;
export const MAX_PACKET_LEN = HEADER_LEN + NONCE_LEN + MAX_PLAINTEXT_BYTES + TAG_LEN;
export const MAX_COUNTER = 0xffffffff;

export class PacketFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PacketFormatError";
  }
}

export class AuthenticationError extends Error {
  constructor(message = "message failed authentication") {
    super(message);
    this.name = "AuthenticationError";
  }
}

export interface PacketHeader {
  dhPublic: Uint8Array;
  pn: number;
  n: number;
}

export interface ParsedPacket {
  header: PacketHeader;
  /** The exact 42 header bytes as received (used as associated data). */
  headerBytes: Uint8Array;
  nonce: Uint8Array;
  /** Ciphertext with the GCM tag appended. */
  ciphertext: Uint8Array;
}

function isCounter(x: unknown): x is number {
  return typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= MAX_COUNTER;
}

export function encodeHeader(header: PacketHeader): Uint8Array {
  assertLength("dhPublic", header.dhPublic, DH_PUBLIC_LEN);
  if (!isCounter(header.pn) || !isCounter(header.n)) throw new RangeError("pn and n must be u32 integers");
  const out = new Uint8Array(HEADER_LEN);
  const view = new DataView(out.buffer);
  out[0] = PACKET_VERSION;
  out[1] = PACKET_TYPE_MESSAGE;
  out.set(header.dhPublic, 2);
  view.setUint32(34, header.pn, false);
  view.setUint32(38, header.n, false);
  return out;
}

export function assemblePacket(headerBytes: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  assertLength("headerBytes", headerBytes, HEADER_LEN);
  assertLength("nonce", nonce, NONCE_LEN);
  return concat(headerBytes, nonce, ciphertext);
}

/** Strict parser: anything that is not exactly our format is rejected before any key is touched. */
export function decodePacket(packet: Uint8Array): ParsedPacket {
  if (!(packet instanceof Uint8Array)) throw new PacketFormatError("packet must be bytes");
  if (packet.length < MIN_PACKET_LEN) throw new PacketFormatError("packet too short");
  if (packet.length > MAX_PACKET_LEN) throw new PacketFormatError("packet too long");
  if (packet[0] !== PACKET_VERSION) throw new PacketFormatError("unsupported packet version");
  if (packet[1] !== PACKET_TYPE_MESSAGE) throw new PacketFormatError("unsupported packet type");
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const headerBytes = packet.slice(0, HEADER_LEN);
  return {
    header: {
      dhPublic: packet.slice(2, 2 + DH_PUBLIC_LEN),
      pn: view.getUint32(34, false),
      n: view.getUint32(38, false),
    },
    headerBytes,
    nonce: packet.slice(HEADER_LEN, HEADER_LEN + NONCE_LEN),
    ciphertext: packet.slice(HEADER_LEN + NONCE_LEN),
  };
}

/**
 * Associated data = u32(len(sessionAd)) || sessionAd || headerBytes.
 * The length prefix keeps the concatenation unambiguous.
 */
export function buildAssociatedData(sessionAd: Uint8Array, headerBytes: Uint8Array): Uint8Array {
  const prefix = new Uint8Array(4);
  new DataView(prefix.buffer).setUint32(0, sessionAd.length, false);
  return concat(prefix, sessionAd, headerBytes);
}
type BufferSource = ArrayBufferView | ArrayBuffer;
type CryptoKey = any;
async function importAesKey(rawKey: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  return subtle.importKey("raw", rawKey as BufferSource, { name: "AES-GCM" }, false, [usage]);
}

/** Encrypts one message with a one-time message key. Returns a fresh random nonce and ciphertext||tag. */
export async function sealMessage(
  messageKey: Uint8Array,
  plaintext: Uint8Array,
  associatedData: Uint8Array,
): Promise<{ nonce: Uint8Array; ciphertext: Uint8Array }> {
  assertLength("messageKey", messageKey, KEY_LEN);
  if (plaintext.length > MAX_PLAINTEXT_BYTES) throw new RangeError("plaintext too large");
  const aeadKey = await kdfMessage(messageKey);
  try {
    const crypto = (
  globalThis as unknown as {
    crypto: {
      subtle: any;
      getRandomValues: <T extends ArrayBufferView>(array: T) => T;
    };
  }
).crypto;
    const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
    const key = await importAesKey(aeadKey, "encrypt");
    const ct = await subtle.encrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: associatedData as BufferSource, tagLength: TAG_LEN * 8 },
      key,
      plaintext as BufferSource,
    );
    return { nonce, ciphertext: new Uint8Array(ct) };
  } finally {
    wipe(aeadKey);
  }
}

/** Decrypts and authenticates. Any failure (wrong key, AD, nonce, or modified bytes) is an AuthenticationError. */
export async function openMessage(
  messageKey: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  associatedData: Uint8Array,
): Promise<Uint8Array> {
  assertLength("messageKey", messageKey, KEY_LEN);
  assertLength("nonce", nonce, NONCE_LEN);
  const aeadKey = await kdfMessage(messageKey);
  try {
    const key = await importAesKey(aeadKey, "decrypt");
    const pt = await subtle.decrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: associatedData as BufferSource, tagLength: TAG_LEN * 8 },
      key,
      ciphertext as BufferSource,
    );
    return new Uint8Array(pt);
  } catch {
    throw new AuthenticationError();
  } finally {
    wipe(aeadKey);
  }
}