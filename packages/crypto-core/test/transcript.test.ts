import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { decodeFields, fromUtf8 } from "../src/encoding.ts";
import {
  TRANSCRIPT_FIELD_COUNT,
  TRANSCRIPT_FIELD_ORDER,
  TranscriptError,
  type TranscriptFields,
  buildTranscript,
  transcriptHash,
} from "../src/transcript.ts";

/** n bytes, all equal to `value` – fixed inputs so the tests are reproducible. */
function filled(n: number, value: number): Uint8Array {
  return new Uint8Array(n).fill(value);
}

function sampleFields(): TranscriptFields {
  return {
    sessionId: filled(16, 0x01),
    initiatorId: "alice",
    responderId: "bob",
    initiatorIdentityKey: filled(32, 0x02),
    responderIdentityKey: filled(32, 0x03),
    initiatorEphemeralKey: filled(32, 0x04),
    responderEphemeralKey: filled(32, 0x05),
    initiatorNonce: filled(32, 0x06),
    responderNonce: filled(32, 0x07),
  };
}

const BYTE_FIELDS = [
  "sessionId",
  "initiatorIdentityKey",
  "responderIdentityKey",
  "initiatorEphemeralKey",
  "responderEphemeralKey",
  "initiatorNonce",
  "responderNonce",
] as const;

describe("buildTranscript", () => {
  it("contains the 15 fields in the order of docs/protocol.md §4.2", () => {
    const f = sampleFields();
    const fields = decodeFields(buildTranscript(f), 15);

    expect(TRANSCRIPT_FIELD_COUNT).toBe(15);
    expect(TRANSCRIPT_FIELD_ORDER).toHaveLength(15);
    expect(fields.slice(0, 6).map((b) => fromUtf8(b))).toEqual([
      "SecureChat-v1",
      "Ed25519",
      "X25519",
      "HKDF-SHA256",
      "HMAC-SHA256",
      "AES-256-GCM",
    ]);
    expect(fields[6]).toEqual(f.sessionId);
    expect(fromUtf8(fields[7]!)).toBe("alice");
    expect(fromUtf8(fields[8]!)).toBe("bob");
    expect(fields[9]).toEqual(f.initiatorIdentityKey);
    expect(fields[10]).toEqual(f.responderIdentityKey);
    expect(fields[11]).toEqual(f.initiatorEphemeralKey);
    expect(fields[12]).toEqual(f.responderEphemeralKey);
    expect(fields[13]).toEqual(f.initiatorNonce);
    expect(fields[14]).toEqual(f.responderNonce);
  });

  it("is deterministic", () => {
    expect(buildTranscript(sampleFields())).toEqual(buildTranscript(sampleFields()));
  });

  it("initiator and responder build identical bytes from their own views", () => {
    const shared = sampleFields();

    // Alice (initiator): her own values + the values she received in message 2.
    const aliceView: TranscriptFields = {
      sessionId: shared.sessionId.slice(),
      initiatorId: "alice",
      responderId: "bob",
      initiatorIdentityKey: shared.initiatorIdentityKey.slice(),
      responderIdentityKey: shared.responderIdentityKey.slice(),
      initiatorEphemeralKey: shared.initiatorEphemeralKey.slice(),
      responderEphemeralKey: shared.responderEphemeralKey.slice(),
      initiatorNonce: shared.initiatorNonce.slice(),
      responderNonce: shared.responderNonce.slice(),
    };
    // Bob (responder): the values he received in message 1 + his own values,
    // filled in a different order. Only the values matter, not who builds it.
    const bobView: TranscriptFields = {
      responderNonce: shared.responderNonce.slice(),
      responderEphemeralKey: shared.responderEphemeralKey.slice(),
      responderIdentityKey: shared.responderIdentityKey.slice(),
      responderId: "bob",
      initiatorNonce: shared.initiatorNonce.slice(),
      initiatorEphemeralKey: shared.initiatorEphemeralKey.slice(),
      initiatorIdentityKey: shared.initiatorIdentityKey.slice(),
      initiatorId: "alice",
      sessionId: shared.sessionId.slice(),
    };

    expect(buildTranscript(aliceView)).toEqual(buildTranscript(bobView));
    expect(transcriptHash(buildTranscript(aliceView))).toEqual(transcriptHash(buildTranscript(bobView)));
  });

  it("changing any single byte field changes the transcript hash", () => {
    const base = transcriptHash(buildTranscript(sampleFields()));
    for (const name of BYTE_FIELDS) {
      const f = sampleFields();
      const changed = f[name].slice();
      changed[0] = changed[0]! ^ 0x01;
      f[name] = changed;
      expect(transcriptHash(buildTranscript(f)), name).not.toEqual(base);
    }
  });

  it("changing either identity changes the transcript hash", () => {
    const base = transcriptHash(buildTranscript(sampleFields()));
    expect(transcriptHash(buildTranscript({ ...sampleFields(), initiatorId: "mallory" }))).not.toEqual(base);
    expect(transcriptHash(buildTranscript({ ...sampleFields(), responderId: "mallory" }))).not.toEqual(base);
  });

  it("field order matters: swapping initiator and responder values changes the bytes", () => {
    const f = sampleFields();
    const swapped: TranscriptFields = {
      ...f,
      initiatorId: f.responderId,
      responderId: f.initiatorId,
      initiatorIdentityKey: f.responderIdentityKey,
      responderIdentityKey: f.initiatorIdentityKey,
      initiatorEphemeralKey: f.responderEphemeralKey,
      responderEphemeralKey: f.initiatorEphemeralKey,
      initiatorNonce: f.responderNonce,
      responderNonce: f.initiatorNonce,
    };
    expect(buildTranscript(swapped)).not.toEqual(buildTranscript(f));
  });

  it("identity boundaries are unambiguous: ab|c differs from a|bc", () => {
    const one = buildTranscript({ ...sampleFields(), initiatorId: "ab", responderId: "c" });
    const two = buildTranscript({ ...sampleFields(), initiatorId: "a", responderId: "bc" });
    expect(one).not.toEqual(two);
  });

  it("copies its inputs: changing an input array afterwards does not change the transcript", () => {
    const f = sampleFields();
    const transcript = buildTranscript(f);
    const before = transcript.slice();
    f.initiatorNonce[0] = 0xff;
    expect(transcript).toEqual(before);
  });

  it("rejects wrong sizes and bad identities", () => {
    const cases: Array<[string, Partial<TranscriptFields>]> = [
      ["short sessionId", { sessionId: filled(15, 1) }],
      ["long sessionId", { sessionId: filled(17, 1) }],
      ["short identity key", { initiatorIdentityKey: filled(31, 2) }],
      ["long identity key", { responderIdentityKey: filled(33, 3) }],
      ["short ephemeral key", { initiatorEphemeralKey: filled(31, 4) }],
      ["empty ephemeral key", { responderEphemeralKey: new Uint8Array(0) }],
      ["short nonce", { initiatorNonce: filled(16, 6) }],
      ["long nonce", { responderNonce: filled(64, 7) }],
      ["empty initiatorId", { initiatorId: "" }],
      ["empty responderId", { responderId: "" }],
      ["same user on both sides", { initiatorId: "bob", responderId: "bob" }],
    ];
    for (const [label, change] of cases) {
      expect(() => buildTranscript({ ...sampleFields(), ...change }), label).toThrow(TranscriptError);
    }
  });
});

describe("transcriptHash", () => {
  it("is SHA-256 of the transcript (32 bytes)", () => {
    const transcript = buildTranscript(sampleFields());
    const th = transcriptHash(transcript);
    expect(th).toHaveLength(32);
    expect(th).toEqual(sha256(transcript));
  });

  it("matches a fixed test vector (any client implementation must produce this value)", () => {
    const th = transcriptHash(buildTranscript(sampleFields()));
    expect(bytesToHex(th)).toBe("2f4d7d91c9736e874346ad7d25f83fed0b3cdceb6ffab9d042840bd6ac012e6b");
  });
});
