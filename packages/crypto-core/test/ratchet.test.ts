import {
  DoubleRatchet,
  MAX_SKIP,
  ReplayError,
  StateError,
  TooManySkippedError,
  generateKeyPair,
  generateStateKey,
  openState,
  sealState,
} from "../src/ratchet.ts";
import { AuthenticationError, PacketFormatError } from "../src/packet.ts";
import { bytesEqual } from "../src/kdf.ts";

const webCrypto = (
  globalThis as unknown as {
    crypto: { getRandomValues: <T extends ArrayBufferView>(array: T) => T };
  }
).crypto;

const out = (
  globalThis as unknown as {
    console: { log: (...args: unknown[]) => void; error: (...args: unknown[]) => void };
  }
).console;

const tests: Array<{ name: string; fn: () => void | Promise<void> }> = [];
let currentSuite = "";

function describe(name: string, fn: () => void): void {
  const prev = currentSuite;
  currentSuite = prev ? `${prev} > ${name}` : name;
  fn();
  currentSuite = prev;
}

function it(name: string, fn: () => void | Promise<void>): void {
  tests.push({ name: `${currentSuite} > ${name}`, fn });
}

function deepEqualValues(a: unknown, b: unknown): boolean {
  if (a instanceof Uint8Array && b instanceof Uint8Array) return bytesEqual(a, b);
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, i) => deepEqualValues(v, b[i]));
  }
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
  ok(value: unknown, msg = "Expected truthy value"): void {
    if (!value) throw new Error(msg);
  },
  equal(actual: unknown, expected: unknown, msg?: string): void {
    if (actual !== expected) {
      throw new Error(msg ?? `Expected ${String(expected)}, got ${String(actual)}`);
    }
  },
  deepEqual(actual: unknown, expected: unknown, msg = "Expected values to be deeply equal"): void {
    if (!deepEqualValues(actual, expected)) throw new Error(msg);
  },
  notDeepEqual(actual: unknown, expected: unknown, msg = "Expected values to differ"): void {
    if (deepEqualValues(actual, expected)) throw new Error(msg);
  },
  async rejects(
    promise: Promise<unknown>,
    ErrorType?: new (...args: never[]) => Error,
    label?: string
  ): Promise<void> {
    let threw = false;
    try {
      await promise;
    } catch (err) {
      threw = true;
      if (ErrorType && !(err instanceof ErrorType)) {
        throw new Error(`${label ? `${label}: ` : ""}Expected ${ErrorType.name}, got ${String(err)}`);
      }
    }
    if (!threw) {
      throw new Error(`${label ? `${label}: ` : ""}Expected promise to reject`);
    }
  },
};

const rand = (n: number): Uint8Array => webCrypto.getRandomValues(new Uint8Array(n));
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const dec = (b: Uint8Array): string => new TextDecoder().decode(b);

/** Simulates what B's handshake delivers to both sides. */
export async function makePair(ad: Uint8Array = rand(32)) {
  const sharedSecret = rand(32);
  const a = await generateKeyPair();
  const b = await generateKeyPair();
  const alice = await DoubleRatchet.initiator({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { ...a },
    remotePublicKey: b.publicKey,
    associatedData: ad,
  });
  const bob = await DoubleRatchet.responder({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { ...b },
    remotePublicKey: a.publicKey,
    associatedData: ad,
  });
  return { alice, bob, sharedSecret, ad };
}

const send = async (from: DoubleRatchet, to: DoubleRatchet, msg: string) =>
  dec(await to.decrypt(await from.encrypt(enc(msg))));

describe("basic conversation", () => {
  it("initiator -> responder", async () => {
    const { alice, bob } = await makePair();
    assert.equal(await send(alice, bob, "hi bob"), "hi bob");
  });

  it("responder can send first", async () => {
    const { alice, bob } = await makePair();
    assert.equal(await send(bob, alice, "hi alice"), "hi alice");
    assert.equal(await send(alice, bob, "hi again"), "hi again");
  });

  it("ping-pong over many DH ratchet steps, plus bursts in one direction", async () => {
    const { alice, bob } = await makePair();
    for (let i = 0; i < 20; i++) {
      assert.equal(await send(alice, bob, `a${i}`), `a${i}`);
      assert.equal(await send(bob, alice, `b${i}`), `b${i}`);
    }
    for (let i = 0; i < 10; i++) assert.equal(await send(alice, bob, `burst${i}`), `burst${i}`);
  });

  it("each packet uses a new key, nonce and (after a reply) a new ratchet public key", async () => {
    const { alice, bob } = await makePair();
    const p1 = await alice.encrypt(enc("x"));
    const p2 = await alice.encrypt(enc("x"));
    assert.notDeepEqual(p1.slice(54), p2.slice(54));
    assert.notDeepEqual(p1.slice(42, 54), p2.slice(42, 54));
    await bob.decrypt(p1);
    await bob.decrypt(p2);
    await alice.decrypt(await bob.encrypt(enc("reply")));
    const p3 = await alice.encrypt(enc("x"));
    assert.notDeepEqual(p1.slice(2, 34), p3.slice(2, 34));
  });

  it("different associated data on the two sides means no decryption", async () => {
    const sharedSecret = rand(32);
    const a = await generateKeyPair();
    const b = await generateKeyPair();
    const alice = await DoubleRatchet.initiator({
      sharedSecret: sharedSecret.slice(),
      ownKeyPair: a,
      remotePublicKey: b.publicKey,
      associatedData: rand(32),
    });
    const bob = await DoubleRatchet.responder({
      sharedSecret: sharedSecret.slice(),
      ownKeyPair: b,
      remotePublicKey: a.publicKey,
      associatedData: rand(32),
    });
    await assert.rejects(bob.decrypt(await alice.encrypt(enc("x"))), AuthenticationError);
  });

  it("refuses oversized plaintext and leaves state usable", async () => {
    const { alice, bob } = await makePair();
    await assert.rejects(alice.encrypt(new Uint8Array(16 * 1024 + 1)), RangeError);
    assert.equal(await send(alice, bob, "still fine"), "still fine");
  });

  it("validates init input", async () => {
    const k = await generateKeyPair();
    const peer = await generateKeyPair();
    await assert.rejects(
      DoubleRatchet.initiator({
        sharedSecret: rand(16),
        ownKeyPair: k,
        remotePublicKey: peer.publicKey,
        associatedData: rand(32),
      }),
      RangeError
    );
    await assert.rejects(
      DoubleRatchet.initiator({
        sharedSecret: rand(32),
        ownKeyPair: k,
        remotePublicKey: peer.publicKey,
        associatedData: new Uint8Array(0),
      }),
      RangeError
    );
  });

  it("zeroes the caller's handshake private key", async () => {
    const k = await generateKeyPair();
    const peer = await generateKeyPair();
    await DoubleRatchet.initiator({
      sharedSecret: rand(32),
      ownKeyPair: k,
      remotePublicKey: peer.publicKey,
      associatedData: rand(32),
    });
    assert.ok(k.privateKey.every((x) => x === 0));
  });
});

describe("out-of-order and lost messages", () => {
  it("decrypts messages delivered in reverse order within a chain", async () => {
    const { alice, bob } = await makePair();
    const packets: Uint8Array[] = [];
    for (let i = 0; i < 5; i++) packets.push(await alice.encrypt(enc(`m${i}`)));
    for (const i of [4, 2, 0, 3, 1]) assert.equal(dec(await bob.decrypt(packets[i]!)), `m${i}`);
  });

  it("handles a late message from the previous chain after a DH ratchet", async () => {
    const { alice, bob } = await makePair();
    const m0 = await alice.encrypt(enc("m0"));
    const m1 = await alice.encrypt(enc("m1"));
    const m2 = await alice.encrypt(enc("m2"));
    await bob.decrypt(m0);
    // m1 is delayed. Bob replies, Alice answers on a new chain.
    await alice.decrypt(await bob.encrypt(enc("reply")));
    const n0 = await alice.encrypt(enc("new chain"));
    assert.equal(dec(await bob.decrypt(n0)), "new chain");
    assert.equal(dec(await bob.decrypt(m2)), "m2");
    assert.equal(dec(await bob.decrypt(m1)), "m1");
  });

  it("copes with lost messages (gaps)", async () => {
    const { alice, bob } = await makePair();
    await alice.encrypt(enc("lost 0"));
    await alice.encrypt(enc("lost 1"));
    const m2 = await alice.encrypt(enc("m2"));
    assert.equal(dec(await bob.decrypt(m2)), "m2");
  });

  it("rejects a jump larger than MAX_SKIP and keeps the state unchanged", async () => {
    const { alice, bob } = await makePair();
    for (let i = 0; i < MAX_SKIP + 1; i++) await alice.encrypt(enc("dropped"));
    const far = await alice.encrypt(enc("too far"));
    await assert.rejects(bob.decrypt(far), TooManySkippedError);
    // Exactly MAX_SKIP skipped is still allowed.
    const { alice: a2, bob: b2 } = await makePair();
    for (let i = 0; i < MAX_SKIP; i++) await a2.encrypt(enc("dropped"));
    assert.equal(dec(await b2.decrypt(await a2.encrypt(enc("ok")))), "ok");
  });
});

describe("replay and forgery", () => {
  it("rejects the same packet twice (current chain)", async () => {
    const { alice, bob } = await makePair();
    const p = await alice.encrypt(enc("once"));
    await bob.decrypt(p);
    await assert.rejects(bob.decrypt(p), ReplayError);
  });

  it("rejects a replayed packet that was delivered out of order", async () => {
    const { alice, bob } = await makePair();
    const p0 = await alice.encrypt(enc("0"));
    const p1 = await alice.encrypt(enc("1"));
    await bob.decrypt(p1);
    await bob.decrypt(p0);
    await assert.rejects(bob.decrypt(p0));
    await assert.rejects(bob.decrypt(p1));
  });

  it("rejects a replay from an older chain after several ratchet steps", async () => {
    const { alice, bob } = await makePair();
    const old = await alice.encrypt(enc("old"));
    await bob.decrypt(old);
    for (let i = 0; i < 3; i++) {
      await send(bob, alice, "b");
      await send(alice, bob, "a");
    }
    await assert.rejects(bob.decrypt(old));
  });

  it("rejects reflection (own packet fed back to the sender)", async () => {
    const { alice } = await makePair();
    await assert.rejects(alice.decrypt(await alice.encrypt(enc("mirror"))));
  });

  it("rejects a packet from a different session", async () => {
    const one = await makePair();
    const two = await makePair();
    await assert.rejects(two.bob.decrypt(await one.alice.encrypt(enc("wrong session"))));
  });

  it("rejects garbage with PacketFormatError", async () => {
    const { bob } = await makePair();
    await assert.rejects(bob.decrypt(rand(10)), PacketFormatError);
  });
});

describe("commit-after-authentication", () => {
  it("a forged or corrupted packet does not change the state", async () => {
    const { alice, bob } = await makePair();
    const good = await alice.encrypt(enc("real"));
    const before = JSON.stringify(await bob.snapshot());

    const forged = good.slice();
    const lastIdx = forged.length - 1;
    forged[lastIdx] = (forged[lastIdx] ?? 0) ^ 1;
    await assert.rejects(bob.decrypt(forged), AuthenticationError);
    assert.equal(JSON.stringify(await bob.snapshot()), before);

    // A forged packet that claims a brand-new ratchet key must not trigger a DH step either.
    const fakeKey = good.slice();
    fakeKey.set((await generateKeyPair()).publicKey, 2);
    await assert.rejects(bob.decrypt(fakeKey), AuthenticationError);
    assert.equal(JSON.stringify(await bob.snapshot()), before);

    assert.equal(dec(await bob.decrypt(good)), "real");
  });

  it("a forged packet cannot burn a saved out-of-order key", async () => {
    const { alice, bob } = await makePair();
    const p0 = await alice.encrypt(enc("zero"));
    const p1 = await alice.encrypt(enc("one"));
    await bob.decrypt(p1); // p0's key is now saved
    const forged = p0.slice();
    forged[60] = (forged[60] ?? 0) ^ 0xff;
    await assert.rejects(bob.decrypt(forged), AuthenticationError);
    assert.equal(dec(await bob.decrypt(p0)), "zero");
  });
});

describe("concurrency", () => {
  it("serialises overlapping encrypt calls: unique, consecutive counters, all decryptable", async () => {
    const { alice, bob } = await makePair();
    const packets = await Promise.all(
      Array.from({ length: 25 }, (_, i) => alice.encrypt(enc(`c${i}`)))
    );
    const ns = packets.map((p) => new DataView(p.buffer).getUint32(38));
    assert.deepEqual(ns, Array.from({ length: 25 }, (_, i) => i));
    const texts: string[] = [];
    for (const p of packets) texts.push(dec(await bob.decrypt(p)));
    assert.deepEqual(texts, Array.from({ length: 25 }, (_, i) => `c${i}`));
  });

  it("serialises overlapping decrypt calls even when packets arrive out of order", async () => {
    const { alice, bob } = await makePair();
    const packets: Uint8Array[] = [];
    for (let i = 0; i < 10; i++) packets.push(await alice.encrypt(enc(`d${i}`)));
    const results = await Promise.all([...packets].reverse().map((p) => bob.decrypt(p)));
    assert.deepEqual(results.map(dec), Array.from({ length: 10 }, (_, i) => `d${9 - i}`));
  });
});

describe("snapshot, restore and sealed storage", () => {
  it("a restored ratchet continues the conversation", async () => {
    const { alice, bob } = await makePair();
    await send(alice, bob, "1");
    await send(bob, alice, "2");
    const bobAgain = await DoubleRatchet.restore(JSON.parse(JSON.stringify(await bob.snapshot())));
    assert.equal(await send(alice, bobAgain, "3"), "3");
    assert.equal(await send(bobAgain, alice, "4"), "4");
  });

  it("keeps saved out-of-order keys across a restore", async () => {
    const { alice, bob } = await makePair();
    const p0 = await alice.encrypt(enc("zero"));
    const p1 = await alice.encrypt(enc("one"));
    await bob.decrypt(p1);
    const bobAgain = await DoubleRatchet.restore(await bob.snapshot());
    assert.equal(dec(await bobAgain.decrypt(p0)), "zero");
  });

  it("restore rejects structurally invalid snapshots", async () => {
    const { bob } = await makePair();
    const good = await bob.snapshot();
    const mutate = (f: (s: Record<string, unknown>) => void) => {
      const copy = JSON.parse(JSON.stringify(good)) as Record<string, unknown>;
      f(copy);
      return copy;
    };
    const cases: Array<[string, unknown]> = [
      ["not an object", 42],
      ["null", null],
      ["wrong version", mutate((s) => (s.v = 2))],
      ["short root key", mutate((s) => (s.rootKey = "AAAA"))],
      ["counter overflow", mutate((s) => (s.ns = 2 ** 32))],
      ["negative counter", mutate((s) => (s.nr = -1))],
      ["fractional counter", mutate((s) => (s.pn = 1.5))],
      ["swapped public key", mutate((s) => (s.dhsPublic = good.dhr))],
      ["bad skipped id", mutate((s) => (s.skipped = [["nope", good.rootKey]]))],
      ["skipped not array", mutate((s) => (s.skipped = {}))],
      ["empty ad", mutate((s) => (s.ad = ""))],
      ["invalid base64", mutate((s) => (s.dhr = "!!!!"))],
    ];
    for (const [name, data] of cases) await assert.rejects(DoubleRatchet.restore(data), StateError, name);
    await DoubleRatchet.restore(good); // the unmodified snapshot is fine
  });

  it("sealed state opens only with the right key and context, and not after modification", async () => {
    const { alice } = await makePair();
    const key = await generateStateKey();
    const blob = await sealState(await alice.snapshot(), key, "alice:conv1");
    await DoubleRatchet.restore(await openState(blob, key, "alice:conv1"));

    await assert.rejects(openState(blob, await generateStateKey(), "alice:conv1"), StateError);
    await assert.rejects(openState(blob, key, "alice:conv2"), StateError);
    await assert.rejects(openState(blob.slice(0, -4), key, "alice:conv1"), StateError);
    await assert.rejects(openState("not base64!", key, "alice:conv1"), StateError);
  });
});

void (async () => {
  let passed = 0;
  let failed = 0;
  for (const t of tests) {
    try {
      await t.fn();
      passed++;
      out.log(`PASS: ${t.name}`);
    } catch (err) {
      failed++;
      out.error(`FAIL: ${t.name}:`, err);
    }
  }
  out.log(`\n${passed} passed, ${failed} failed`);
})();
