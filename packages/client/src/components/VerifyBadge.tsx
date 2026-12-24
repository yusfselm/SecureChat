// Owner: B – "verified" / "unverified" / "key changed" label for a peer (PDF §5).
//
// The state is shown as TEXT plus a symbol, never as colour alone, so it is readable
// without colours and unambiguous in screenshots for the report.
import type { PeerStatus } from "@securechat/crypto-core";

const LABELS: Record<PeerStatus, { symbol: string; text: string; color: string }> = {
  verified: { symbol: "✔", text: "Verified", color: "#1a7f37" },
  unverified: { symbol: "?", text: "Unverified", color: "#9a6700" },
  "key-changed": { symbol: "✖", text: "Key changed – not verified", color: "#cf222e" },
};

export interface VerifyBadgeProps {
  status: PeerStatus;
}

export function VerifyBadge({ status }: VerifyBadgeProps) {
  const { symbol, text, color } = LABELS[status];
  return (
    <span
      data-status={status}
      style={{ border: `1px solid ${color}`, color, borderRadius: 4, padding: "1px 6px", fontSize: 13 }}
    >
      {symbol} {text}
    </span>
  );
}
