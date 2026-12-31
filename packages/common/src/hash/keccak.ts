// This file is a copy of packages/sha3/src/keccak.ts of webpqc
// (https://github.com/dajiaji/webpqc, commit 80833c66). Do not edit it here:
// change it there, and copy it again.

/**
 * This file is based on noble-hashes (https://github.com/paulmillr/noble-hashes).
 *
 * noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com)
 *
 * The original file is located at:
 * https://github.com/paulmillr/noble-hashes/blob/4e358a46d682adfb005ae6314ec999f2513086b9/src/sha3.ts
 */

/**
 * The Keccak permutation and a minimal sponge on top of it.
 *
 * This is all an implementation of ML-KEM or ML-DSA needs, so it has no
 * dependencies and no input validation, to keep the bundles small. The hash
 * functions for applications (`sha3_256`, `shake256`, ...) are in `sha3.ts`.
 * @module
 */

/**
 * The getter of %TypedArray%.prototype.length. Unlike the property of the
 * value, it cannot be overridden by a subclass of Uint8Array, so it gives the
 * number of the elements which are really there: all of them are absorbed,
 * whatever length the value reports.
 */
const typedArrayLength = /* @__PURE__ */ (() =>
  Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    "length",
  )!.get as (this: unknown) => number)();

// The round constants of Iota. They are computed with 32-bit integers only:
// they are 64-bit values with bits only at 2^j - 1 (j = 0..6), which are kept
// as two 32-bit halves. (The constants of Rho and Pi are written out in
// keccakP below, as the amounts of the shifts.)
// Pure calls, not a loop of the module: a bundler can drop them when unused.
const SHA3_IOTA_LO = /* @__PURE__ */ iota(false);
const SHA3_IOTA_HI = /* @__PURE__ */ iota(true);

/** The low or the high halves of the round constants of Iota. */
function iota(high: boolean): Uint32Array {
  const out = new Uint32Array(24);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = ((R << 1) ^ ((R >> 7) * 0x71)) % 256;
      if (R & 2) {
        if (j < 6) {
          if (!high) out[round] ^= 1 << ((1 << j) - 1);
        } else if (high) {
          out[round] ^= 1 << 31;
        }
      }
    }
  }
  return out;
}

/**
 * The state after an odd number of rounds: see keccakP. It is cleared before
 * keccakP returns.
 */
const KECCAK_T = /* @__PURE__ */ new Uint32Array(50);

/**
 * `keccakf1600` internal function, additionally allows to adjust round count,
 * which must be even.
 *
 * The state is 25 lanes of 64 bits, A[x + 5y], each of which is two 32-bit
 * words of `s`: the low one at 2(x + 5y), and the high one next to it (a
 * BigInt is too slow in JavaScript).
 *
 * A round reads the state from one array and writes the next state to
 * another one, so that each word is read twice and written once in a round,
 * and nothing is updated in place. The rounds are therefore done in pairs:
 * from `s` to KECCAK_T, and back to `s`. All the intermediate values are
 * local variables. This is several times faster on some JavaScript engines
 * than updating one array in place with a scratch array.
 *
 * A round is written out, as follows.
 *
 * - Theta: `c<x>` is the parity of the column x, and `d<x>` is what is
 *   added to its lanes.
 * - Rho and Pi: `b<x>` is the lane which moves to the column x of a row,
 *   with `d` added, rotated. They are computed for a row at a time.
 * - Chi and Iota: the row of the next state is written, with the round
 *   constant added to the lane 0.
 *
 * There is no branch and no table lookup which depends on the state.
 */
export function keccakP(s: Uint32Array, rounds: number = 24): void {
  if ((rounds & 1) !== 0) {
    throw new Error("the number of rounds must be even");
  }
  const T = KECCAK_T;
  for (let round = 24 - rounds; round < 24; round += 2) {
    {
      const c0l = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
      const c0h = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
      const c1l = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
      const c1h = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
      const c2l = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
      const c2h = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
      const c3l = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
      const c3h = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
      const c4l = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
      const c4h = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
      const d0l = c4l ^ ((c1l << 1) | (c1h >>> 31));
      const d0h = c4h ^ ((c1h << 1) | (c1l >>> 31));
      const d1l = c0l ^ ((c2l << 1) | (c2h >>> 31));
      const d1h = c0h ^ ((c2h << 1) | (c2l >>> 31));
      const d2l = c1l ^ ((c3l << 1) | (c3h >>> 31));
      const d2h = c1h ^ ((c3h << 1) | (c3l >>> 31));
      const d3l = c2l ^ ((c4l << 1) | (c4h >>> 31));
      const d3h = c2h ^ ((c4h << 1) | (c4l >>> 31));
      const d4l = c3l ^ ((c0l << 1) | (c0h >>> 31));
      const d4h = c3h ^ ((c0h << 1) | (c0l >>> 31));
      {
        const t0l = s[0] ^ d0l, t0h = s[1] ^ d0h;
        const b0l = t0l, b0h = t0h;
        const t1l = s[12] ^ d1l, t1h = s[13] ^ d1h;
        const b1l = (t1h << 12) | (t1l >>> 20),
          b1h = (t1l << 12) | (t1h >>> 20);
        const t2l = s[24] ^ d2l, t2h = s[25] ^ d2h;
        const b2l = (t2h << 11) | (t2l >>> 21),
          b2h = (t2l << 11) | (t2h >>> 21);
        const t3l = s[36] ^ d3l, t3h = s[37] ^ d3h;
        const b3l = (t3l << 21) | (t3h >>> 11),
          b3h = (t3h << 21) | (t3l >>> 11);
        const t4l = s[48] ^ d4l, t4h = s[49] ^ d4h;
        const b4l = (t4l << 14) | (t4h >>> 18),
          b4h = (t4h << 14) | (t4l >>> 18);
        T[0] = b0l ^ (~b1l & b2l) ^ SHA3_IOTA_LO[round];
        T[1] = b0h ^ (~b1h & b2h) ^ SHA3_IOTA_HI[round];
        T[2] = b1l ^ (~b2l & b3l);
        T[3] = b1h ^ (~b2h & b3h);
        T[4] = b2l ^ (~b3l & b4l);
        T[5] = b2h ^ (~b3h & b4h);
        T[6] = b3l ^ (~b4l & b0l);
        T[7] = b3h ^ (~b4h & b0h);
        T[8] = b4l ^ (~b0l & b1l);
        T[9] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = s[6] ^ d3l, t0h = s[7] ^ d3h;
        const b0l = (t0l << 28) | (t0h >>> 4), b0h = (t0h << 28) | (t0l >>> 4);
        const t1l = s[18] ^ d4l, t1h = s[19] ^ d4h;
        const b1l = (t1l << 20) | (t1h >>> 12),
          b1h = (t1h << 20) | (t1l >>> 12);
        const t2l = s[20] ^ d0l, t2h = s[21] ^ d0h;
        const b2l = (t2l << 3) | (t2h >>> 29), b2h = (t2h << 3) | (t2l >>> 29);
        const t3l = s[32] ^ d1l, t3h = s[33] ^ d1h;
        const b3l = (t3h << 13) | (t3l >>> 19),
          b3h = (t3l << 13) | (t3h >>> 19);
        const t4l = s[44] ^ d2l, t4h = s[45] ^ d2h;
        const b4l = (t4h << 29) | (t4l >>> 3), b4h = (t4l << 29) | (t4h >>> 3);
        T[10] = b0l ^ (~b1l & b2l);
        T[11] = b0h ^ (~b1h & b2h);
        T[12] = b1l ^ (~b2l & b3l);
        T[13] = b1h ^ (~b2h & b3h);
        T[14] = b2l ^ (~b3l & b4l);
        T[15] = b2h ^ (~b3h & b4h);
        T[16] = b3l ^ (~b4l & b0l);
        T[17] = b3h ^ (~b4h & b0h);
        T[18] = b4l ^ (~b0l & b1l);
        T[19] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = s[2] ^ d1l, t0h = s[3] ^ d1h;
        const b0l = (t0l << 1) | (t0h >>> 31), b0h = (t0h << 1) | (t0l >>> 31);
        const t1l = s[14] ^ d2l, t1h = s[15] ^ d2h;
        const b1l = (t1l << 6) | (t1h >>> 26), b1h = (t1h << 6) | (t1l >>> 26);
        const t2l = s[26] ^ d3l, t2h = s[27] ^ d3h;
        const b2l = (t2l << 25) | (t2h >>> 7), b2h = (t2h << 25) | (t2l >>> 7);
        const t3l = s[38] ^ d4l, t3h = s[39] ^ d4h;
        const b3l = (t3l << 8) | (t3h >>> 24), b3h = (t3h << 8) | (t3l >>> 24);
        const t4l = s[40] ^ d0l, t4h = s[41] ^ d0h;
        const b4l = (t4l << 18) | (t4h >>> 14),
          b4h = (t4h << 18) | (t4l >>> 14);
        T[20] = b0l ^ (~b1l & b2l);
        T[21] = b0h ^ (~b1h & b2h);
        T[22] = b1l ^ (~b2l & b3l);
        T[23] = b1h ^ (~b2h & b3h);
        T[24] = b2l ^ (~b3l & b4l);
        T[25] = b2h ^ (~b3h & b4h);
        T[26] = b3l ^ (~b4l & b0l);
        T[27] = b3h ^ (~b4h & b0h);
        T[28] = b4l ^ (~b0l & b1l);
        T[29] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = s[8] ^ d4l, t0h = s[9] ^ d4h;
        const b0l = (t0l << 27) | (t0h >>> 5), b0h = (t0h << 27) | (t0l >>> 5);
        const t1l = s[10] ^ d0l, t1h = s[11] ^ d0h;
        const b1l = (t1h << 4) | (t1l >>> 28), b1h = (t1l << 4) | (t1h >>> 28);
        const t2l = s[22] ^ d1l, t2h = s[23] ^ d1h;
        const b2l = (t2l << 10) | (t2h >>> 22),
          b2h = (t2h << 10) | (t2l >>> 22);
        const t3l = s[34] ^ d2l, t3h = s[35] ^ d2h;
        const b3l = (t3l << 15) | (t3h >>> 17),
          b3h = (t3h << 15) | (t3l >>> 17);
        const t4l = s[46] ^ d3l, t4h = s[47] ^ d3h;
        const b4l = (t4h << 24) | (t4l >>> 8), b4h = (t4l << 24) | (t4h >>> 8);
        T[30] = b0l ^ (~b1l & b2l);
        T[31] = b0h ^ (~b1h & b2h);
        T[32] = b1l ^ (~b2l & b3l);
        T[33] = b1h ^ (~b2h & b3h);
        T[34] = b2l ^ (~b3l & b4l);
        T[35] = b2h ^ (~b3h & b4h);
        T[36] = b3l ^ (~b4l & b0l);
        T[37] = b3h ^ (~b4h & b0h);
        T[38] = b4l ^ (~b0l & b1l);
        T[39] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = s[4] ^ d2l, t0h = s[5] ^ d2h;
        const b0l = (t0h << 30) | (t0l >>> 2), b0h = (t0l << 30) | (t0h >>> 2);
        const t1l = s[16] ^ d3l, t1h = s[17] ^ d3h;
        const b1l = (t1h << 23) | (t1l >>> 9), b1h = (t1l << 23) | (t1h >>> 9);
        const t2l = s[28] ^ d4l, t2h = s[29] ^ d4h;
        const b2l = (t2h << 7) | (t2l >>> 25), b2h = (t2l << 7) | (t2h >>> 25);
        const t3l = s[30] ^ d0l, t3h = s[31] ^ d0h;
        const b3l = (t3h << 9) | (t3l >>> 23), b3h = (t3l << 9) | (t3h >>> 23);
        const t4l = s[42] ^ d1l, t4h = s[43] ^ d1h;
        const b4l = (t4l << 2) | (t4h >>> 30), b4h = (t4h << 2) | (t4l >>> 30);
        T[40] = b0l ^ (~b1l & b2l);
        T[41] = b0h ^ (~b1h & b2h);
        T[42] = b1l ^ (~b2l & b3l);
        T[43] = b1h ^ (~b2h & b3h);
        T[44] = b2l ^ (~b3l & b4l);
        T[45] = b2h ^ (~b3h & b4h);
        T[46] = b3l ^ (~b4l & b0l);
        T[47] = b3h ^ (~b4h & b0h);
        T[48] = b4l ^ (~b0l & b1l);
        T[49] = b4h ^ (~b0h & b1h);
      }
    }
    {
      const c0l = T[0] ^ T[10] ^ T[20] ^ T[30] ^ T[40];
      const c0h = T[1] ^ T[11] ^ T[21] ^ T[31] ^ T[41];
      const c1l = T[2] ^ T[12] ^ T[22] ^ T[32] ^ T[42];
      const c1h = T[3] ^ T[13] ^ T[23] ^ T[33] ^ T[43];
      const c2l = T[4] ^ T[14] ^ T[24] ^ T[34] ^ T[44];
      const c2h = T[5] ^ T[15] ^ T[25] ^ T[35] ^ T[45];
      const c3l = T[6] ^ T[16] ^ T[26] ^ T[36] ^ T[46];
      const c3h = T[7] ^ T[17] ^ T[27] ^ T[37] ^ T[47];
      const c4l = T[8] ^ T[18] ^ T[28] ^ T[38] ^ T[48];
      const c4h = T[9] ^ T[19] ^ T[29] ^ T[39] ^ T[49];
      const d0l = c4l ^ ((c1l << 1) | (c1h >>> 31));
      const d0h = c4h ^ ((c1h << 1) | (c1l >>> 31));
      const d1l = c0l ^ ((c2l << 1) | (c2h >>> 31));
      const d1h = c0h ^ ((c2h << 1) | (c2l >>> 31));
      const d2l = c1l ^ ((c3l << 1) | (c3h >>> 31));
      const d2h = c1h ^ ((c3h << 1) | (c3l >>> 31));
      const d3l = c2l ^ ((c4l << 1) | (c4h >>> 31));
      const d3h = c2h ^ ((c4h << 1) | (c4l >>> 31));
      const d4l = c3l ^ ((c0l << 1) | (c0h >>> 31));
      const d4h = c3h ^ ((c0h << 1) | (c0l >>> 31));
      {
        const t0l = T[0] ^ d0l, t0h = T[1] ^ d0h;
        const b0l = t0l, b0h = t0h;
        const t1l = T[12] ^ d1l, t1h = T[13] ^ d1h;
        const b1l = (t1h << 12) | (t1l >>> 20),
          b1h = (t1l << 12) | (t1h >>> 20);
        const t2l = T[24] ^ d2l, t2h = T[25] ^ d2h;
        const b2l = (t2h << 11) | (t2l >>> 21),
          b2h = (t2l << 11) | (t2h >>> 21);
        const t3l = T[36] ^ d3l, t3h = T[37] ^ d3h;
        const b3l = (t3l << 21) | (t3h >>> 11),
          b3h = (t3h << 21) | (t3l >>> 11);
        const t4l = T[48] ^ d4l, t4h = T[49] ^ d4h;
        const b4l = (t4l << 14) | (t4h >>> 18),
          b4h = (t4h << 14) | (t4l >>> 18);
        s[0] = b0l ^ (~b1l & b2l) ^ SHA3_IOTA_LO[round + 1];
        s[1] = b0h ^ (~b1h & b2h) ^ SHA3_IOTA_HI[round + 1];
        s[2] = b1l ^ (~b2l & b3l);
        s[3] = b1h ^ (~b2h & b3h);
        s[4] = b2l ^ (~b3l & b4l);
        s[5] = b2h ^ (~b3h & b4h);
        s[6] = b3l ^ (~b4l & b0l);
        s[7] = b3h ^ (~b4h & b0h);
        s[8] = b4l ^ (~b0l & b1l);
        s[9] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = T[6] ^ d3l, t0h = T[7] ^ d3h;
        const b0l = (t0l << 28) | (t0h >>> 4), b0h = (t0h << 28) | (t0l >>> 4);
        const t1l = T[18] ^ d4l, t1h = T[19] ^ d4h;
        const b1l = (t1l << 20) | (t1h >>> 12),
          b1h = (t1h << 20) | (t1l >>> 12);
        const t2l = T[20] ^ d0l, t2h = T[21] ^ d0h;
        const b2l = (t2l << 3) | (t2h >>> 29), b2h = (t2h << 3) | (t2l >>> 29);
        const t3l = T[32] ^ d1l, t3h = T[33] ^ d1h;
        const b3l = (t3h << 13) | (t3l >>> 19),
          b3h = (t3l << 13) | (t3h >>> 19);
        const t4l = T[44] ^ d2l, t4h = T[45] ^ d2h;
        const b4l = (t4h << 29) | (t4l >>> 3), b4h = (t4l << 29) | (t4h >>> 3);
        s[10] = b0l ^ (~b1l & b2l);
        s[11] = b0h ^ (~b1h & b2h);
        s[12] = b1l ^ (~b2l & b3l);
        s[13] = b1h ^ (~b2h & b3h);
        s[14] = b2l ^ (~b3l & b4l);
        s[15] = b2h ^ (~b3h & b4h);
        s[16] = b3l ^ (~b4l & b0l);
        s[17] = b3h ^ (~b4h & b0h);
        s[18] = b4l ^ (~b0l & b1l);
        s[19] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = T[2] ^ d1l, t0h = T[3] ^ d1h;
        const b0l = (t0l << 1) | (t0h >>> 31), b0h = (t0h << 1) | (t0l >>> 31);
        const t1l = T[14] ^ d2l, t1h = T[15] ^ d2h;
        const b1l = (t1l << 6) | (t1h >>> 26), b1h = (t1h << 6) | (t1l >>> 26);
        const t2l = T[26] ^ d3l, t2h = T[27] ^ d3h;
        const b2l = (t2l << 25) | (t2h >>> 7), b2h = (t2h << 25) | (t2l >>> 7);
        const t3l = T[38] ^ d4l, t3h = T[39] ^ d4h;
        const b3l = (t3l << 8) | (t3h >>> 24), b3h = (t3h << 8) | (t3l >>> 24);
        const t4l = T[40] ^ d0l, t4h = T[41] ^ d0h;
        const b4l = (t4l << 18) | (t4h >>> 14),
          b4h = (t4h << 18) | (t4l >>> 14);
        s[20] = b0l ^ (~b1l & b2l);
        s[21] = b0h ^ (~b1h & b2h);
        s[22] = b1l ^ (~b2l & b3l);
        s[23] = b1h ^ (~b2h & b3h);
        s[24] = b2l ^ (~b3l & b4l);
        s[25] = b2h ^ (~b3h & b4h);
        s[26] = b3l ^ (~b4l & b0l);
        s[27] = b3h ^ (~b4h & b0h);
        s[28] = b4l ^ (~b0l & b1l);
        s[29] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = T[8] ^ d4l, t0h = T[9] ^ d4h;
        const b0l = (t0l << 27) | (t0h >>> 5), b0h = (t0h << 27) | (t0l >>> 5);
        const t1l = T[10] ^ d0l, t1h = T[11] ^ d0h;
        const b1l = (t1h << 4) | (t1l >>> 28), b1h = (t1l << 4) | (t1h >>> 28);
        const t2l = T[22] ^ d1l, t2h = T[23] ^ d1h;
        const b2l = (t2l << 10) | (t2h >>> 22),
          b2h = (t2h << 10) | (t2l >>> 22);
        const t3l = T[34] ^ d2l, t3h = T[35] ^ d2h;
        const b3l = (t3l << 15) | (t3h >>> 17),
          b3h = (t3h << 15) | (t3l >>> 17);
        const t4l = T[46] ^ d3l, t4h = T[47] ^ d3h;
        const b4l = (t4h << 24) | (t4l >>> 8), b4h = (t4l << 24) | (t4h >>> 8);
        s[30] = b0l ^ (~b1l & b2l);
        s[31] = b0h ^ (~b1h & b2h);
        s[32] = b1l ^ (~b2l & b3l);
        s[33] = b1h ^ (~b2h & b3h);
        s[34] = b2l ^ (~b3l & b4l);
        s[35] = b2h ^ (~b3h & b4h);
        s[36] = b3l ^ (~b4l & b0l);
        s[37] = b3h ^ (~b4h & b0h);
        s[38] = b4l ^ (~b0l & b1l);
        s[39] = b4h ^ (~b0h & b1h);
      }
      {
        const t0l = T[4] ^ d2l, t0h = T[5] ^ d2h;
        const b0l = (t0h << 30) | (t0l >>> 2), b0h = (t0l << 30) | (t0h >>> 2);
        const t1l = T[16] ^ d3l, t1h = T[17] ^ d3h;
        const b1l = (t1h << 23) | (t1l >>> 9), b1h = (t1l << 23) | (t1h >>> 9);
        const t2l = T[28] ^ d4l, t2h = T[29] ^ d4h;
        const b2l = (t2h << 7) | (t2l >>> 25), b2h = (t2l << 7) | (t2h >>> 25);
        const t3l = T[30] ^ d0l, t3h = T[31] ^ d0h;
        const b3l = (t3h << 9) | (t3l >>> 23), b3h = (t3l << 9) | (t3h >>> 23);
        const t4l = T[42] ^ d1l, t4h = T[43] ^ d1h;
        const b4l = (t4l << 2) | (t4h >>> 30), b4h = (t4h << 2) | (t4l >>> 30);
        s[40] = b0l ^ (~b1l & b2l);
        s[41] = b0h ^ (~b1h & b2h);
        s[42] = b1l ^ (~b2l & b3l);
        s[43] = b1h ^ (~b2h & b3h);
        s[44] = b2l ^ (~b3l & b4l);
        s[45] = b2h ^ (~b3h & b4h);
        s[46] = b3l ^ (~b4l & b0l);
        s[47] = b3h ^ (~b4h & b0h);
        s[48] = b4l ^ (~b0l & b1l);
        s[49] = b4h ^ (~b0h & b1h);
      }
    }
  }
  // an intermediate state must not be left behind
  T.fill(0);
}

// Is current platform little-endian? Most are. Big-Endian platform: IBM
const isLE: boolean =
  /* @__PURE__ */ (() =>
    new Uint8Array(new Uint32Array([0x11223344]).buffer)[0] === 0x44)();

// In place byte swap for Uint32Array, on a big-endian platform only.
function swap32IfBE(arr: Uint32Array): void {
  if (isLE) return;
  for (let i = 0; i < arr.length; i++) {
    const word = arr[i];
    arr[i] = ((word << 24) & 0xff000000) |
      ((word << 8) & 0xff0000) |
      ((word >>> 8) & 0xff00) |
      ((word >>> 24) & 0xff);
  }
}

/**
 * A minimal Keccak sponge: absorb with `updateUnsafe()`, squeeze with
 * `writeIntoUnsafe()` (which can be called repeatedly), and `reset()` to
 * reuse the instance.
 *
 * Nothing is validated: the caller must pass Uint8Array, and must not absorb
 * after squeezing without `reset()`. See `Keccak` in `sha3.ts` for the
 * validating hash interface built on this.
 */
export class KeccakCore {
  protected state: Uint8Array;
  protected pos = 0;
  protected posOut = 0;
  protected finished = false;
  protected state32: Uint32Array;

  public blockLen: number;
  public suffix: number;
  public outputLen: number;
  protected enableXOF: boolean;
  protected rounds: number;

  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(
    blockLen: number,
    suffix: number,
    outputLen: number,
    enableXOF = false,
    rounds: number = 24,
  ) {
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.rounds = rounds;
    // 1600 = 5x5 matrix of 64bit.  1600 bits === 200 bytes
    this.state = new Uint8Array(200);
    this.state32 = new Uint32Array(this.state.buffer);
  }
  /** Resets instance to initial (empty) state for reuse. */
  reset(): void {
    this.state.fill(0);
    this.pos = 0;
    this.posOut = 0;
    this.finished = false;
  }
  protected keccak(): void {
    swap32IfBE(this.state32);
    keccakP(this.state32, this.rounds);
    swap32IfBE(this.state32);
    this.posOut = 0;
    this.pos = 0;
  }
  /** Absorbs data. Caller must ensure valid state and input. */
  updateUnsafe(data: Uint8Array): this {
    const { blockLen, state } = this;
    const len = typedArrayLength.call(data);
    for (let pos = 0; pos < len;) {
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++) state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen) this.keccak();
    }
    return this;
  }
  protected finish(): void {
    if (this.finished) return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    // Do the padding
    state[pos] ^= suffix;
    if ((suffix & 0x80) !== 0 && pos === blockLen - 1) this.keccak();
    state[blockLen - 1] ^= 0x80;
    this.keccak();
  }
  /** Squeezes into `out`. Caller must ensure valid state and output. */
  writeIntoUnsafe(out: Uint8Array): Uint8Array {
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = out.length; pos < len;) {
      if (this.posOut >= blockLen) this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
}
