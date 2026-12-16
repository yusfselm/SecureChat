/**
 * Owner: C
 * Spec: PDF §7 "Key management", Signal Double Ratchet spec §3 (KDF_RK, KDF_CK)
 */
import { createHmac, hkdfSync } from "node:crypto";

const INFO_ROOT_RATCHET = new TextEncoder().encode("SecureChat-v1-RootRatchet");
const INFO_MSG_MATERIAL = new TextEncoder().encode("SecureChat-v1-MessageKey");
const CHAIN_INPUT_MSG_KEY = new Uint8Array([0x01]);
const CHAIN_INPUT_NEXT_CK = new Uint8Array([0x02]);

export function kdfRootKey(
  rootKey: Uint8Array,
  dhOutput: Uint8Array
): { rootKey: Uint8Array; chainKey: Uint8Array } {
  const okm = new Uint8Array(
    hkdfSync("sha256", dhOutput, rootKey, INFO_ROOT_RATCHET, 64)
  );
  return {
    rootKey: okm.slice(0, 32),
    chainKey: okm.slice(32, 64),
  };
}

export function kdfChainKey(
  chainKey: Uint8Array
): { chainKey: Uint8Array; messageKey: Uint8Array } {
  const messageKey = new Uint8Array(
    createHmac("sha256", chainKey).update(CHAIN_INPUT_MSG_KEY).digest()
  );
  const nextChainKey = new Uint8Array(
    createHmac("sha256", chainKey).update(CHAIN_INPUT_NEXT_CK).digest()
  );
  return {
    chainKey: nextChainKey,
    messageKey,
  };
}

export function messageKeyMaterial(
  messageKey: Uint8Array
): { aesKey: Uint8Array; nonce: Uint8Array } {
  const zeroSalt = new Uint8Array(32);
  const okm = new Uint8Array(
    hkdfSync("sha256", messageKey, zeroSalt, INFO_MSG_MATERIAL, 44)
  );
  return {
    aesKey: okm.slice(0, 32),
    nonce: okm.slice(32, 44),
  };
}