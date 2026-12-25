/**
 * Owner: B – turns the HandshakeResult (handshake.ts) into the input of the Double Ratchet (ratchet.ts).
 *
 * - Root key: HandshakeResult.rootKey (HKDF output, never the raw ECDH output).
 * - Ratchet keys (PDF §7): the responder keeps its handshake ephemeral key pair as its first
 *   ratchet key pair; the initiator generates a new one inside DoubleRatchet.initiator().
 * - Associated data: conversation id, session id, both user ids (initiator first) and the
 *   transcript hash, length-prefixed. The ratchet adds the packet header (ratchet key, PN, N),
 *   so a packet from another conversation, session or user pair fails authentication.
 */
import { DoubleRatchet, concatBytes, encodeFields, utf8 } from "@securechat/crypto-core";
import type { HandshakeResult } from "@securechat/crypto-core";

/**
 * The handshake uses raw 32-byte X25519 private keys, Web Crypto in ratchet.ts imports PKCS#8.
 * For X25519 the PKCS#8 form is this fixed DER prefix followed by the 32 key bytes (RFC 8410).
 */
const PKCS8_X25519_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

/** Session part of the associated data. Both sides must get exactly the same bytes. */
export function sessionAssociatedData(r: HandshakeResult): Uint8Array {
  const [initiatorId, responderId] = r.role === "initiator" ? [r.selfId, r.peerId] : [r.peerId, r.selfId];
  return encodeFields([
    utf8(r.conversationId),
    r.sessionId,
    utf8(initiatorId),
    utf8(responderId),
    r.transcriptHash,
  ]);
}

/** Creates the ratchet and wipes the handshake keys, which are no longer needed afterwards. */
export async function createRatchet(r: HandshakeResult): Promise<DoubleRatchet> {
  const associatedData = sessionAssociatedData(r);
  try {
    if (r.role === "initiator") {
      if (!r.peerRatchetPublicKey) throw new Error("handshake result has no peer ratchet key");
      return await DoubleRatchet.initiator({
        sharedSecret: r.rootKey,
        remotePublicKey: r.peerRatchetPublicKey,
        associatedData,
        // Not used for the initiator, but RatchetInit requires a value of the right size.
        ownKeyPair: { publicKey: new Uint8Array(32), privateKey: new Uint8Array(48) },
      });
    }
    if (!r.ownRatchetKeyPair) throw new Error("handshake result has no own ratchet key pair");
    return await DoubleRatchet.responder({
      sharedSecret: r.rootKey,
      ownKeyPair: {
        publicKey: r.ownRatchetKeyPair.publicKey,
        privateKey: concatBytes(PKCS8_X25519_PREFIX, r.ownRatchetKeyPair.privateKey), // wiped by the ratchet
      },
      // Not used for the responder: it learns the initiator's ratchet key from the first message.
      remotePublicKey: new Uint8Array(32),
      associatedData,
    });
  } finally {
    r.rootKey.fill(0);
    r.ownRatchetKeyPair?.privateKey.fill(0);
  }
}
