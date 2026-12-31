# Changes

## Unreleased

- Replace the Keccak permutation and sponge with those of webpqc
  (packages/sha3), which are a few times faster. The outputs of `Keccak`,
  `sha3_256`, `sha3_384`, `sha3_512`, `shake128` and `shake256` do not change.
  `Keccak` accepts only an even number of rounds now.

## Version 1.14.0

Released 2026-12-30

- Add the one-stage KDF framework defined in draft-ietf-hpke-hpke:
  `OneStageKdfInterface`, the `OneStageKdf` base class, `isOneStageKdf()`,
  `buildLabeledDeriveIkm()` and `lengthPrefixed()`.
- Export the `Keccak` class so that extension packages can build XOFs such as
  TurboSHAKE on top of it.
- Work around WebKit failing to generate or import an X25519/X448 private key
  whose first byte is `0x00`: key pair generation falls back to importing a
  random private key, and such a key is imported as a JWK.
- Apply the Firefox workaround for exporting an EC private key imported from a
  PKCS#8 without the public key (Mozilla bug 2000795) to `serializePrivateKey()`
  as well.
- Import the HMAC key for the empty HKDF salt once per KDF instance instead of
  on every `extract()` call.

## Version 1.13.0

Released 2026-11-08

- Fix the labeled HKDF info encoding so that output lengths of 256 bytes or more
  are encoded as `I2OSP(L, 2)` as required by RFC 9180. Previously, the upper
  byte was dropped, so `export()` with such lengths produced values that did not
  interoperate with other HPKE implementations.
- Allow `concat()` to take any number of arrays, and use it to build HKDF
  labeled inputs and DHKEM contexts, reducing bundle size.
- Fix EC DHKEM public key derivation on Firefox (Mozilla bug 2000795) by
  re-importing the PKCS#8 re-export instead of recomputing the point, which
  could yield the negated public key. Removes the BigInt fallback and the `p`,
  `b`, `gx` and `gy` fields of `EcCurve`, reducing bundle size.
- Throw `DeserializeError` when deriving an EC DHKEM public key from a
  non-extractable private key, instead of possibly using the negated public key.
- Reduce bundle size by using identifier values directly in the HKDF and
  `Hybridkem` classes instead of referencing the `KdfId` and `KemId` objects.

## Version 1.12.0

Released 2026-11-07

- Clear temporary DHKEM shared-secret material on success and failure. Custom
  `DhkemPrimitives.dh()` implementations must return fresh, caller-owned
  buffers.
- Reduce SHA3 initialization and bundle size by removing unused Rho/Pi tables
  and using fixed-shift rotations in Theta.
- Accept arbitrary-length HKDF salts using WebCrypto when no extraction callback
  is supplied, while preserving legacy callback precedence.
- Reduce X-Wing bundle size by specializing Montgomery curve option validation.
- Reduce bundle size and temporary copies in the HKDF expand loop.
- Reject oversized HKDF expansion requests before key import and buffer
  allocation.
- Reduce bundle size by sharing DH and KEM context construction between base and
  authenticated DHKEM operations.
- Export raw X25519 primitives shared by DHKEM and X-Wing.
- Move `XCurveNativeDhkemPrimitives` from core and add `X_CURVE_X25519` /
  `X_CURVE_X448` curve parameters.
- Harden the X25519/X448 Montgomery ladder against secret-dependent timing
  (full-width cswap mask, low-order public keys rejected before the ladder),
  ported from noble-curves 2.3.0. Reported by George Stergiopoulos (Athens
  University of Economics and Business).

## Version 1.11.0

Released 2026-11-03

- [(#802) chore(npm): mark ESM output as side-effect free for tree shaking.](https://github.com/dajiaji/hpke-js/pull/802)
- [(#788) chore(npm): add funding field to generated package.json.](https://github.com/dajiaji/hpke-js/pull/788)
- [(#784) chore(common): remove dead code and invalid pure annotations.](https://github.com/dajiaji/hpke-js/pull/784)
- [(#783) fix(common): suppress browser crypto externalization.](https://github.com/dajiaji/hpke-js/pull/783)
- [(#776) fix: isolate DNT npm installs from workspaces.](https://github.com/dajiaji/hpke-js/pull/776)
- [(#748) refactor(hkdf): share extract fallback across implementations.](https://github.com/dajiaji/hpke-js/pull/748)
- [(#742) fix(common): validate numberToBytesLE fits output length.](https://github.com/dajiaji/hpke-js/pull/742)
- [(#738) perf(common): optimize Montgomery ladder and add X25519/X448 benches.](https://github.com/dajiaji/hpke-js/pull/738)

## Version 1.10.1

Released 2026-03-12

- [(#511) Update info length limit to 268435456 (256 MB).](https://github.com/dajiaji/hpke-js/issues/511)

## Version 1.10.0

Released 2026-03-08

- [(#728) perf(common): unroll SHA3/Keccak and simplify u64 and kyber utils.](https://github.com/dajiaji/hpke-js/pull/728)
- [(#716) refactor: share X25519/X448 DhkemPrimitives via common XCurve base.](https://github.com/dajiaji/hpke-js/pull/716)
- [(#715) refactor: reuse common noble utilities in chacha20poly1305.](https://github.com/dajiaji/hpke-js/pull/715)
- [(#714) refactor: normalize bigint literals and reuse common helpers.](https://github.com/dajiaji/hpke-js/pull/714)
- [(#718) refactor: add test:node prepare steps and use BufferSource in HPKE interfaces.](https://github.com/dajiaji/hpke-js/pull/718)
- [(#725) chore: exclude CHANGES.md from JSR publish and add .npmignore to npm packages.](https://github.com/dajiaji/hpke-js/pull/725)

## Version 1.9.0

Released 2026-03-01

- [(#696) common: widen KDF input types from ArrayBuffer to ArrayBufferLike | ArrayBufferView.](https://github.com/dajiaji/hpke-js/pull/664)
- [(#696) common: add and export buffer conversion helpers (toArrayBuffer, toUint8Array) and tests.](https://github.com/dajiaji/hpke-js/pull/696)

## Version 1.8.2

Released 2026-01-05

- [(#684) common: fix i2Osp for large integers.](https://github.com/dajiaji/hpke-js/pull/684)
- [(#667) base: add npm badge to README.](https://github.com/dajiaji/hpke-js/pull/667)
- [(#663) base: use jsonc for deno.json under packages.](https://github.com/dajiaji/hpke-js/pull/663)
- [(#662) common: add sha3_384.](https://github.com/dajiaji/hpke-js/pull/662)
- [(#659) common: refine utils/noble.](https://github.com/dajiaji/hpke-js/pull/659)
- [(#655) common: add sha3.](https://github.com/dajiaji/hpke-js/pull/655)
- [(#654) common: add sha3 kdf identifiers.](https://github.com/dajiaji/hpke-js/pull/654)

## Version 1.8.1

Released 2025-08-14

- [(#625) base: add deno task test:browsers.](https://github.com/dajiaji/hpke-js/pull/625)
- [(#623) base: update test dependencies.](https://github.com/dajiaji/hpke-js/pull/623)
- [(#622) base: add deno task update.](https://github.com/dajiaji/hpke-js/pull/622)
- [(#617) base: add deno task dry-publish.](https://github.com/dajiaji/hpke-js/pull/617)
- [(#616) base: add deno task minify.](https://github.com/dajiaji/hpke-js/pull/616)
- [(#615) base: remove dependency on noble/hashes/sha3.](https://github.com/dajiaji/hpke-js/pull/615)
- [(#614) base: add deno task npm-build.](https://github.com/dajiaji/hpke-js/pull/614)
- [(#613) base: add deno task check.](https://github.com/dajiaji/hpke-js/pull/613)
- [(#610) base: remove path to noble from tsconfig.json.](https://github.com/dajiaji/hpke-js/pull/610)

## Version 1.8.0

Released 2025-08-13

- [(#605) common: remove unused const value.](https://github.com/dajiaji/hpke-js/pull/605)
- [(#602) common: add utilities for curves.](https://github.com/dajiaji/hpke-js/pull/602)
- [(#599) common: add test for hmac and sha2.](https://github.com/dajiaji/hpke-js/pull/599)
- [(#598) common: add hmac and sha2.](https://github.com/dajiaji/hpke-js/pull/598)

## Version 1.7.3

Released 2025-06-01

- [(#520) Add support for Node.js 24.](https://github.com/dajiaji/hpke-js/pull/520)
- [(#519) Fix typo.](https://github.com/dajiaji/hpke-js/pull/519)
- [(#518) Remove Deno v1 from supported environments.](https://github.com/dajiaji/hpke-js/pull/518)
- [(#517) Fix version of devDependencies.](https://github.com/dajiaji/hpke-js/pull/517)
- [(#515) Fix version specification for setup-node.](https://github.com/dajiaji/hpke-js/pull/515)
- [(#514) Bump denoland/setup-deno to v2.](https://github.com/dajiaji/hpke-js/pull/514)
- [(#513) Drop support for Deno 1.x.](https://github.com/dajiaji/hpke-js/pull/513)
- [(#512) Update info length limit to 65536.](https://github.com/dajiaji/hpke-js/pull/512)
- [(#504) Add Add deno check to deno.json.](https://github.com/dajiaji/hpke-js/pull/504)
- [(#503) Add CONTRIBUTING.md.](https://github.com/dajiaji/hpke-js/pull/503)
- [(#502) Bump Node.js version on CI to Node.js 22.](https://github.com/dajiaji/hpke-js/pull/502)
- [(#501) Add support for Node.js 23.](https://github.com/dajiaji/hpke-js/pull/501)
- [(#491) Remove package-lock.json for cloudflare.](https://github.com/dajiaji/hpke-js/pull/491)

## Version 1.7.2

Released 2025-03-09

- [(#483) Apply deno formatter/linter.](https://github.com/dajiaji/hpke-js/pull/483)
- [(#483) Fix type declaration error.](https://github.com/dajiaji/hpke-js/pull/483)

## Version 1.7.1

Released 2024-11-06

- [(#470) Add ML-KEM-* to KemId.](https://github.com/dajiaji/hpke-js/pull/470)

## Version 1.7.0

Released 2024-11-06

- [(#460) Add JsonWebKeyExtended interface for AKP.](https://github.com/dajiaji/hpke-js/pull/460)

## Version 1.6.1

Released 2024-11-05

- [(#454) Rename HybridkemXWing to XWing.](https://github.com/dajiaji/hpke-js/pull/454)
