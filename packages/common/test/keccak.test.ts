// These tests follow those of the Keccak permutation and sponge in
// packages/mlkem/test/hashes.test.ts of webpqc
// (https://github.com/dajiaji/webpqc, commit 80833c66).

import { assertEquals, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { KeccakCore as Keccak, keccakP } from "../src/hash/keccak.ts";
import { Keccak as KeccakHash, sha3_256 } from "../src/hash/sha3.ts";

describe("keccakP", () => {
  it("should be Keccak-f[1600] for 24 rounds", () => {
    // The lane 0 after the permutation of the all-zero state is
    // 0xF1258F7940E1DDE7 (the Keccak team's
    // KeccakF-1600-IntermediateValues.txt).
    const s = new Uint32Array(50);
    keccakP(s);
    assertEquals(s[0], 0x40e1dde7);
    assertEquals(s[1], 0xf1258f79);
  });

  it("should do the last rounds for a smaller number of rounds", () => {
    // Keccak-p[1600, 12] is the last 12 rounds of Keccak-f[1600], with the
    // round constants 12 to 23. The expected state is the output of both
    // @noble/hashes 2.4.0 and the implementation which this one replaced,
    // for the state whose words are all 0x01234567.
    const s = new Uint32Array(50).fill(0x01234567);
    keccakP(s, 12);
    // deno-fmt-ignore
    assertEquals(Array.from(s), [
      0x6ee22818, 0x5e5c4c1c, 0xef55bad4, 0x443f4b7b, 0x962506b7,
      0xd6e82986, 0xf0977d37, 0x63b45ff2, 0x98783d56, 0x17d4d8e5,
      0xa0377705, 0x31c3e89d, 0xa647443d, 0x64b310ee, 0xbdf2877e,
      0xd560fce3, 0xe779040c, 0x7df2f7a5, 0x9eec829d, 0xf5a472db,
      0xcc05b87a, 0xfd7c7259, 0x0fb7b182, 0x24a4d271, 0xe8881000,
      0x36468aaf, 0x09ca0fa3, 0x468d83ef, 0x49a45e67, 0x6528ccbe,
      0xf4bb3b47, 0x2e10502b, 0xca979046, 0xdd9ae945, 0x9bd80929,
      0xb6650ba0, 0x668f68af, 0x72ed8122, 0xd8c67768, 0x1bede0dd,
      0x54399bb8, 0x277081a4, 0x6bac3d49, 0x721f0c53, 0x3c3d20b1,
      0x4d6b2888, 0xa0d00a3d, 0x07e91d16, 0x4479bffe, 0x92582b30,
    ]);
  });

  it("should throw for an odd number of rounds", () => {
    assertThrows(
      () => keccakP(new Uint32Array(50), 23),
      Error,
      "the number of rounds must be even",
    );
  });
});

describe("Keccak input length", () => {
  // A Uint8Array which reports another number of elements than it has.
  class FakeLength extends Uint8Array {
    #reported: number;
    constructor(size: number, reported: number) {
      super(size);
      this.#reported = reported;
    }
    override get length(): number {
      return this.#reported;
    }
  }

  it("absorbs all the octets which the input has", () => {
    const digest = (data: Uint8Array): Uint8Array =>
      new Keccak(136, 0x1f, 32, true).updateUnsafe(data).writeIntoUnsafe(
        new Uint8Array(32),
      );
    // shorter than a block, a block, and longer than a block
    for (const size of [0, 1, 135, 136, 137, 300]) {
      const plain = new Uint8Array(size);
      for (let i = 0; i < size; i++) plain[i] = i * 7 + 1;
      for (const reported of [0, 1, size + 1, 1000]) {
        const data = new FakeLength(size, reported);
        data.set(plain);
        assertEquals(digest(data), digest(plain));
      }
    }
  });
});

describe("Keccak zeroization", () => {
  // deno-lint-ignore no-explicit-any
  const internals = (v: unknown): any => v;
  const isZero = (v: ArrayLike<number>) =>
    Array.prototype.every.call(v, (x: number) => x === 0);
  const msg = new TextEncoder().encode("hello world");

  // the minimal sponge, and the hash interface on it
  for (const Class of [Keccak, KeccakHash]) {
    it(`${Class.name}.reset should clear the state`, () => {
      const h = new Class(136, 0x1f, 32, true);
      h.updateUnsafe(msg).writeIntoUnsafe(new Uint8Array(32));
      assertEquals(isZero(internals(h).state), false);
      h.reset();
      assertEquals(isZero(internals(h).state), true);
    });
  }

  it("destroy should clear the state", () => {
    // destroy() is of the hash interface, not of the minimal sponge
    const h = new KeccakHash(136, 0x1f, 32, true);
    h.updateUnsafe(msg).writeIntoUnsafe(new Uint8Array(32));
    h.destroy();
    assertEquals(isZero(internals(h).state), true);
  });

  it("digest should clear the state", () => {
    const h = sha3_256.create();
    h.update(msg).digest();
    assertEquals(isZero(internals(h).state), true);
  });
});
