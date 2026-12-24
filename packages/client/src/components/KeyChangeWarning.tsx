// Owner: B – clear warning on identity key change or failed verification (PDF §2, §5, §7).
//
// Shown instead of the chat input. The conversation stays stopped until the user compares the
// new fingerprint again (key change) or starts a new session (failed verification).
import type { HandshakeErrorCode } from "@securechat/crypto-core";

export type WarningKind =
  | "key-changed" // identity key of the peer changed
  | "handshake-failed" // handshake rejected (signature, confirmation, invalid values)
  | "message-failed"; // a received message failed authentication and was dropped

export interface KeyChangeWarningProps {
  kind: WarningKind;
  peerName: string;
  /** Machine-readable reason from the handshake, shown as small print for the report/demo. */
  code?: HandshakeErrorCode;
  /** key-changed only: lets the user go back to the fingerprint comparison. */
  onReverify?: () => void;
}

const TITLES: Record<WarningKind, string> = {
  "key-changed": "Identity key changed",
  "handshake-failed": "Secure session could not be established",
  "message-failed": "Message verification failed",
};

function explanation(kind: WarningKind, peerName: string): string {
  switch (kind) {
    case "key-changed":
      return (
        `The identity key of ${peerName} is different from the one you verified. This can mean ${peerName} ` +
        `restarted the app (a new key pair is created on every start) – or that someone is impersonating them. ` +
        `The conversation is stopped. Compare the new fingerprint with ${peerName} outside SecureChat before continuing.`
      );
    case "handshake-failed":
      return (
        `The key exchange with ${peerName} was rejected because a signature or confirmation value was invalid. ` +
        `No messages were sent or accepted. Do not trust this session.`
      );
    case "message-failed":
      return (
        `A message that claims to come from ${peerName} failed authentication and was discarded. ` +
        `It was changed, replayed, or did not belong to this session. Earlier messages are not affected.`
      );
  }
}

export function KeyChangeWarning({ kind, peerName, code, onReverify }: KeyChangeWarningProps) {
  return (
    <div
      role="alert"
      data-kind={kind}
      style={{ border: "2px solid #cf222e", background: "#ffebe9", color: "#82071e", padding: 12, borderRadius: 6 }}
    >
      <strong>⚠ {TITLES[kind]}</strong>
      <p>{explanation(kind, peerName)}</p>
      {kind === "key-changed" && onReverify && <button onClick={onReverify}>Compare fingerprint again</button>}
      {code && <small>Reason: {code}</small>}
    </div>
  );
}
