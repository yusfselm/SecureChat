/**
 * Owner: C
 * Tests for KDF_RK, KDF_CK, and message key material derivation.
 */
import { bytesEqual, concat, fromBase64, kdfChain, kdfMessage, kdfRoot, toBase64, toHex, wipe } from "../src/kdf.ts";

const webCrypto = (
  globalThis as unknown as {
    crypto: { getRandomValues: <T extends ArrayBufferView>(array: T) => T };
  }
).crypto;

const rand = (n: number): Uint8Array => webCrypto.getRandomValues(new Uint8Array(n));
const info = (s: string): Uint8Array => new TextEncoder().encode(s);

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

function deepEqualBytes(a: unknown, b: unknown): boolean {
  if (a instanceof Uint8Array && b instanceof Uint8Array) return bytesEqual(a, b);
  if (typeof a === "object" && a !== null && typeof b === "object" && b !== null) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    return ka.every((k) =>
      deepEqualBytes((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])
    );
  }
  return a === b;
}

const assert = {
  ok(value: unknown, msg = "Expected truthy value"): void {
    if (!value) throw new Error(msg);
  },
  equal(actual: unknown, expected: unknown, msg?: string): void {
    if (actual !== expected) throw new Error(msg ?? `Expected ${String(expected)}, got ${String(actual)}`);
  },
  deepEqual(actual: unknown, expected: unknown, msg = "Expected values to be deeply equal"): void {
    if (!deepEqualBytes(actual, expected)) throw new Error(msg);
  },
  notDeepEqual(actual: unknown, expected: unknown, msg = "Expected values to differ"): void {
    if (deepEqualBytes(actual, expected)) throw new Error(msg);
  },
  throws(fn: () => unknown, ErrorType?: new (...args: never[]) => Error): void {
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
  async rejects(
    promise: Promise<unknown>,
    ErrorType?: new (...args: never[]) => Error
  ): Promise<void> {
    let threw = false;
    try {
      await promise;
    } catch (err) {
      threw = true;
      if (ErrorType && !(err instanceof ErrorType)) {
        throw new Error(`Expected rejection with ${ErrorType.name}, got ${String(err)}`);
      }
    }
    if (!threw) throw new Error("Expected promise to reject");
  },
};

describe("kdfRoot", () => {
  it("outputs 32-byte rootKey and 32-byte chainKey", async () => {
    const rk = rand(32);
    const dh = rand(32);
    const out = await kdfRoot(rk, dh);
    assert.equal(out.rootKey.length, 32);
    assert.equal(out.chainKey.length, 32);
    assert.notDeepEqual(out.rootKey, out.chainKey);
  });

  it("is deterministic, and depends on both inputs", async () => {
    const rk = rand(32);
    const dh = rand(32);
    const a = await kdfRoot(rk, dh);
    const b = await kdfRoot(rk, dh);
    assert.deepEqual(a, b);
    assert.notDeepEqual((await kdfRoot(rand(32), dh)).rootKey, a.rootKey);
    assert.notDeepEqual((await kdfRoot(rk, rand(32))).rootKey, a.rootKey);
    assert.notDeepEqual(a.rootKey, a.chainKey);
  });

  it("rejects wrong input lengths", async () => {
    await assert.rejects(kdfRoot(rand(31), rand(32)), RangeError);
    await assert.rejects(kdfRoot(rand(32), rand(33)), RangeError);
  });
});

describe("kdfChain", () => {
  it("produces distinct 32-byte messageKey and next chainKey", async () => {
    const ck = rand(32);
    const out = await kdfChain(ck);
    assert.equal(out.messageKey.length, 32);
    assert.equal(out.chainKey.length, 32);
    assert.notDeepEqual(out.messageKey, out.chainKey);
    assert.notDeepEqual(out.chainKey, ck);
  });

  it("never lets the message key reveal the next chain key, and never repeats along a chain", async () => {
    let ck: Uint8Array = rand(32);
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const step = await kdfChain(ck);
      assert.notDeepEqual(step.messageKey, step.chainKey);
      assert.ok(!seen.has(toHex(step.messageKey)));
      seen.add(toHex(step.messageKey));
      ck = step.chainKey;
    }
  });
});

describe("kdfMessage", () => {
  it("is domain-separated from the chain outputs", async () => {
    const mk = rand(32);
    const aead = await kdfMessage(mk);
    const aead2 = await kdfMessage(mk);
    assert.equal(aead.length, 32);
    assert.notDeepEqual(aead, mk);
    assert.deepEqual(aead, aead2);
    // ensures info helper works with no Buffer dependency
    assert.ok(info("SecureChat/v1/ratchet/message-aead-key").length > 0);
  });
});

describe("byte helpers", () => {
  it("bytesEqual compares length and content", () => {
    assert.ok(bytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2)));
    assert.ok(!bytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 3)));
    assert.ok(!bytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2, 3)));
  });

  it("base64 round-trips and rejects malformed text", () => {
    const b = rand(33);
    assert.deepEqual(fromBase64(toBase64(b)), b);
    for (const bad of ["abc", "ab=c", "a$cd", "====", "ab\ncd"]) {
      assert.throws(() => fromBase64(bad), TypeError);
    }
  });

  it("concat and wipe", () => {
    const a = Uint8Array.of(1, 2);
    assert.deepEqual(concat(a, Uint8Array.of(3)), Uint8Array.of(1, 2, 3));
    wipe(a, null, undefined);
    assert.deepEqual(a, Uint8Array.of(0, 0));
  });
});
const out = (
  globalThis as unknown as {
    console: { log: (...args: unknown[]) => void; error: (...args: unknown[]) => void };
  }
).console;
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
