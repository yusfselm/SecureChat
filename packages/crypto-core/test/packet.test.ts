import { bytesEqual } from "../src/kdf.js";
import {
  AuthenticationError,
  HEADER_LEN,
  MAX_PACKET_LEN,
  MAX_PLAINTEXT_BYTES,
  MIN_PACKET_LEN,
  NONCE_LEN,
  PacketFormatError,
  assemblePacket,
  buildAssociatedData,
  decodePacket,
  encodeHeader,
  openMessage,
  sealMessage,
} from "../src/packet.js";

const webCrypto = (
  globalThis as unknown as {
    crypto: { getRandomValues: <T extends ArrayBufferView>(array: T) => T };
  }
).crypto;

const describe = (_name: string, fn: () => void) => fn();

const it = (name: string, fn: () => void | Promise<void>) => {
  void Promise.resolve()
    .then(fn)
    .catch((err) => {
      throw new Error(`FAIL [${name}]: ${String(err)}`);
    });
};

function deepEqualValues(a: unknown, b: unknown): boolean {
  if (a instanceof Uint8Array && b instanceof Uint8Array) return bytesEqual(a, b);
  if (typeof a === "object" && a !== null && typeof b === "object" && b !== null) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    return ka.every((k) =>
      deepEqualValues((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])
    );
  }
  return a === b;
}

const assert = {
  equal: (a: unknown, b: unknown) => {
    if (a !== b) throw new Error(`Expected ${String(b)}, got ${String(a)}`);
  },
  deepEqual: (a: unknown, b: unknown) => {
    if (!deepEqualValues(a, b)) throw new Error("Expected values to be deeply equal");
  },
  notDeepEqual: (a: unknown, b: unknown) => {
    if (deepEqualValues(a, b)) throw new Error("Expected values to differ");
  },
  throws: (fn: () => unknown, ErrorType?: new (...args: never[]) => Error) => {
    let threw = false;
    try {
      fn();
    } catch (err) {
      threw = true;
      if (ErrorType && !(err instanceof ErrorType)) {
        throw new Error(`Expected ${ErrorType.name}, got ${String(err)}`);
      }
    }
    if (!threw) throw new Error("Expected function to throw");
  },
  rejects: async (
    p: Promise<unknown>,
    ErrorType?: new (...args: never[]) => Error,
    label?: string
  ) => {
    let threw = false;
    try {
      await p;
    } catch (err) {
      threw = true;
      if (ErrorType && !(err instanceof ErrorType)) {
        throw new Error(`${label ? `${label}: ` : ""}Expected ${ErrorType.name}, got ${String(err)}`);
      }
    }
    if (!threw) throw new Error(`${label ? `${label}: ` : ""}Expected promise to reject`);
  },
};

const rand = (n: number) => webCrypto.getRandomValues(new Uint8Array(n));
const text = (s: string) => new TextEncoder().encode(s);

function makePacket(pt = text("hello")) {
  const mk = rand(32);
  const headerBytes = encodeHeader({ dhPublic: rand(32), pn: 7, n: 9 });
  const ad = buildAssociatedData(rand(32), headerBytes);
  return { mk, headerBytes, ad, pt, sealed: sealMessage(mk, pt, ad) };
}

describe("header and packet layout", () => {
  it("encodes the documented field offsets", async () => {
    const dh = rand(32);
    const h = encodeHeader({ dhPublic: dh, pn: 0x01020304, n: 0x0a0b0c0d });
    assert.equal(h.length, HEADER_LEN);
    assert.equal(h[0], 1);
    assert.equal(h[1], 1);
    assert.deepEqual(h.slice(2, 34), dh);
    assert.deepEqual(h.slice(34, 38), Uint8Array.of(1, 2, 3, 4));
    assert.deepEqual(h.slice(38, 42), Uint8Array.of(0x0a, 0x0b, 0x0c, 0x0d));
  });

  it("round-trips through assemblePacket and decodePacket", async () => {
    const { headerBytes, sealed } = makePacket();
    const { nonce, ciphertext } = await sealed;
    const parsed = decodePacket(assemblePacket(headerBytes, nonce, ciphertext));
    assert.equal(parsed.header.pn, 7);
    assert.equal(parsed.header.n, 9);
    assert.deepEqual(parsed.headerBytes, headerBytes);
    assert.deepEqual(parsed.nonce, nonce);
    assert.deepEqual(parsed.ciphertext, ciphertext);
  });

  it("rejects out-of-range counters when encoding", () => {
    for (const bad of [-1, 2 ** 32, 1.5, NaN]) {
      assert.throws(() => encodeHeader({ dhPublic: rand(32), pn: bad, n: 0 }), RangeError);
      assert.throws(() => encodeHeader({ dhPublic: rand(32), pn: 0, n: bad }), RangeError);
    }
  });

  it("rejects malformed packets before any crypto", async () => {
    const { headerBytes, sealed } = makePacket();
    const { nonce, ciphertext } = await sealed;
    const good = assemblePacket(headerBytes, nonce, ciphertext);
    assert.throws(() => decodePacket(good.slice(0, MIN_PACKET_LEN - 1)), PacketFormatError);
    assert.throws(() => decodePacket(new Uint8Array(MAX_PACKET_LEN + 1)), PacketFormatError);
    assert.throws(() => decodePacket(new Uint8Array(0)), PacketFormatError);
    const wrongVersion = good.slice();
    wrongVersion[0] = 2;
    assert.throws(() => decodePacket(wrongVersion), PacketFormatError);
    const wrongType = good.slice();
    wrongType[1] = 9;
    assert.throws(() => decodePacket(wrongType), PacketFormatError);
  });
});

describe("AES-256-GCM sealing", () => {
  it("opens with the right key, nonce and associated data", async () => {
    const { mk, ad, pt, sealed } = makePacket(text("secret message"));
    const { nonce, ciphertext } = await sealed;
    assert.equal(nonce.length, NONCE_LEN);
    assert.equal(ciphertext.length, pt.length + 16);
    assert.deepEqual(await openMessage(mk, nonce, ciphertext, ad), pt);
  });

  it("sealing the same message twice gives a different nonce and ciphertext", async () => {
    const mk = rand(32);
    const ad = rand(40);
    const a = await sealMessage(mk, text("same"), ad);
    const b = await sealMessage(mk, text("same"), ad);
    assert.notDeepEqual(a.nonce, b.nonce);
    assert.notDeepEqual(a.ciphertext, b.ciphertext);
  });

  it("fails on a wrong key, nonce, associated data, or any modified ciphertext/tag byte", async () => {
    const { mk, ad, sealed } = makePacket(text("integrity"));
    const { nonce, ciphertext } = await sealed;
    await assert.rejects(openMessage(rand(32), nonce, ciphertext, ad), AuthenticationError);
    await assert.rejects(openMessage(mk, rand(12), ciphertext, ad), AuthenticationError);
    await assert.rejects(openMessage(mk, nonce, ciphertext, rand(ad.length)), AuthenticationError);
    for (let i = 0; i < ciphertext.length; i++) {
      const t = ciphertext.slice();
      t[i] = t[i]! ^ 0x01;
      await assert.rejects(openMessage(mk, nonce, t, ad), AuthenticationError, `byte ${i}`);
    }
    await assert.rejects(openMessage(mk, nonce, ciphertext.slice(0, -1), ad), AuthenticationError);
  });

  it("supports empty messages and refuses oversized ones", async () => {
    const mk = rand(32);
    const ad = rand(8);
    const { nonce, ciphertext } = await sealMessage(mk, new Uint8Array(0), ad);
    assert.equal((await openMessage(mk, nonce, ciphertext, ad)).length, 0);
    await assert.rejects(sealMessage(mk, new Uint8Array(MAX_PLAINTEXT_BYTES + 1), ad), RangeError);
  });
});

describe("buildAssociatedData", () => {
  it("is unambiguous: moving bytes between session AD and header changes the result", () => {
    const a = buildAssociatedData(text("ab"), text("c"));
    const b = buildAssociatedData(text("a"), text("bc"));
    assert.notDeepEqual(a, b);
  });
});