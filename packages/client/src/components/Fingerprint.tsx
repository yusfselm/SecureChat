// Owner: B – shows own and peer SHA-256 fingerprints + "Verify" action (PDF §5).
//
// The fingerprint is computed here from the public key bytes with crypto-core, so what the
// user compares is exactly the key the handshake will use. The user must compare the peer's
// fingerprint through a channel that does NOT pass through the SecureChat server (face to
// face, phone call, another messenger). Only then may "Verify" be pressed.
//
// onVerify receives the key that was on the screen when the button was pressed. The caller
// passes it to PeerKeyStore.markVerified(), which refuses it if the peer's key changed in the
// meantime – so the user can never verify a key different from the one they compared.
import { useState } from "react";
import { fingerprint } from "@securechat/crypto-core";
import type { PeerStatus } from "@securechat/crypto-core";
import { VerifyBadge } from "./VerifyBadge.tsx";

export interface FingerprintProps {
  selfName: string;
  selfPublicKey: Uint8Array;
  peerName: string;
  peerPublicKey: Uint8Array;
  status: PeerStatus;
  onVerify: (peerPublicKeyShown: Uint8Array) => void;
}

const mono = { fontFamily: "ui-monospace, Menlo, monospace", fontSize: 13, wordSpacing: 6 } as const;

export function Fingerprint({ selfName, selfPublicKey, peerName, peerPublicKey, status, onVerify }: FingerprintProps) {
  const [compared, setCompared] = useState(false);
  const verified = status === "verified";

  return (
    <section aria-label={`Identity fingerprints of ${selfName} and ${peerName}`}>
      <h3>
        {peerName} <VerifyBadge status={status} />
      </h3>

      <p>Your fingerprint ({selfName}) – the other person should see exactly this:</p>
      <code data-testid="self-fingerprint" style={mono}>
        {fingerprint(selfPublicKey)}
      </code>

      <p>Fingerprint of {peerName}:</p>
      <code data-testid="peer-fingerprint" style={mono}>
        {fingerprint(peerPublicKey)}
      </code>

      {!verified && (
        <>
          <p>
            Compare the two fingerprints with {peerName} through a channel that does not use SecureChat (in person,
            phone call, another messenger). Press Verify only if they are identical.
          </p>
          <label>
            <input type="checkbox" checked={compared} onChange={(e) => setCompared(e.target.checked)} /> I compared
            the fingerprints with {peerName} outside SecureChat and they match
          </label>{" "}
          <button disabled={!compared} onClick={() => onVerify(peerPublicKey.slice())}>
            Verify
          </button>
        </>
      )}
    </section>
  );
}
