/**
 * Owner: C
 * Spec: PDF §7 "Key management", Signal Double Ratchet spec §3 (KDF_RK, KDF_CK)
 */
const subtle = (globalThis as unknown as { crypto: { subtle: any } }).crypto.subtle;
const utf8 = new TextEncoder();

export const KEY_LEN = 32;

const INFO_ROOT = utf8.encode("SecureChat/v1/ratchet/root-and-chain");
const INFO_MESSAGE_KEY = utf8.encode("SecureChat/v1/ratchet/message-aead-key");
const CHAIN_INPUT_MESSAGE_KEY = new Uint8Array([0x01]);
const CHAIN_INPUT_NEXT_CHAIN = new Uint8Array([0x02]);

/* ------------------------------------------------------------------ */
/* Byte helpers (swap for B's encoding.ts once it is merged, if wanted) */
/* ------------------------------------------------------------------ */

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** Best-effort zeroisation. JS cannot guarantee no copies exist, but this removes the reference we hold. */
export function wipe(...arrays: Array<Uint8Array | null | undefined>): void {
  for (const a of arrays) a?.fill(0);
}

/** Length-checked, constant-time comparison. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export function toBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;

    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;

    const triplet = (b0 << 16) | (b1 << 8) | b2;

    out += BASE64_ALPHABET[(triplet >> 18) & 0x3f];
    out += BASE64_ALPHABET[(triplet >> 12) & 0x3f];
    out += hasB1 ? BASE64_ALPHABET[(triplet >> 6) & 0x3f] : "=";
    out += hasB2 ? BASE64_ALPHABET[triplet & 0x3f] : "=";
  }
  return out;
}

export function fromBase64(text: string): Uint8Array {
  if (
    typeof text !== "string" ||
    text.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(text)
  ) {
    throw new TypeError("invalid base64");
  }

  if (text.length === 0) return new Uint8Array(0);

  const padding = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((text.length / 4) * 3 - padding);

  let outIdx = 0;
  for (let i = 0; i < text.length; i += 4) {
    const c0 = BASE64_ALPHABET.indexOf(text[i] ?? "");
    const c1 = BASE64_ALPHABET.indexOf(text[i + 1] ?? "");
    const c2 = text[i + 2] === "=" ? 0 : BASE64_ALPHABET.indexOf(text[i + 2] ?? "");
    const c3 = text[i + 3] === "=" ? 0 : BASE64_ALPHABET.indexOf(text[i + 3] ?? "");

    const triplet = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;

    out[outIdx++] = (triplet >> 16) & 0xff;
    if (text[i + 2] !== "=") out[outIdx++] = (triplet >> 8) & 0xff;
    if (text[i + 3] !== "=") out[outIdx++] = triplet & 0xff;
  }

  return out;
}

export function assertLength(name: string, bytes: Uint8Array, length: number): void {
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new RangeError(`${name} must be exactly ${length} bytes`);
  }
}

/* ------------------------------------------------------------------ */
/* Primitives                                                          */
/* ------------------------------------------------------------------ */
type BufferSource = ArrayBufferView | ArrayBuffer;
async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, lengthBytes: number): Promise<Uint8Array> {
  const key = await subtle.importKey("raw", ikm as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: info as BufferSource },
    key,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, data as BufferSource));
}

/* ------------------------------------------------------------------ */
/* Ratchet KDFs                                                        */
/* ------------------------------------------------------------------ */

/**
 * KDF_RK: mixes a fresh Diffie-Hellman output into the root key.
 * HKDF salt = old root key, input = DH output, output = 64 bytes split in two.
 */
export async function kdfRoot(
  rootKey: Uint8Array,
  dhOutput: Uint8Array,
): Promise<{ rootKey: Uint8Array; chainKey: Uint8Array }> {
  assertLength("rootKey", rootKey, KEY_LEN);
  assertLength("dhOutput", dhOutput, KEY_LEN);
  const okm = await hkdf(dhOutput, rootKey, INFO_ROOT, KEY_LEN * 2);
  const result = { rootKey: okm.slice(0, KEY_LEN), chainKey: okm.slice(KEY_LEN) };
  wipe(okm);
  return result;
}

/**
 * KDF_CK: one step of a symmetric chain.
 * messageKey = HMAC(ck, 0x01), nextChainKey = HMAC(ck, 0x02).
 * The caller must discard the old chain key; that is what gives forward secrecy.
 */
export async function kdfChain(chainKey: Uint8Array): Promise<{ chainKey: Uint8Array; messageKey: Uint8Array }> {
  assertLength("chainKey", chainKey, KEY_LEN);
  const messageKey = await hmacSha256(chainKey, CHAIN_INPUT_MESSAGE_KEY);
  const nextChainKey = await hmacSha256(chainKey, CHAIN_INPUT_NEXT_CHAIN);
  return { chainKey: nextChainKey, messageKey };
}

/** KDF_MK: turns a one-time message key into the AES-256-GCM key (separate label from the chain). */
export async function kdfMessage(messageKey: Uint8Array): Promise<Uint8Array> {
  assertLength("messageKey", messageKey, KEY_LEN);
  return hkdf(messageKey, new Uint8Array(0), INFO_MESSAGE_KEY, KEY_LEN);
}