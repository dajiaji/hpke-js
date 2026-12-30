# Changes

## Unreleased

## Version 1.11.0

Released 2026-12-30

- Add `Chacha20Poly1305`, an AEAD built on the ChaCha20-Poly1305 of the Web
  Cryptography API. It works only on the runtimes that support the algorithm
  natively; `@hpke/chacha20poly1305` remains the choice for the other runtimes
  and for small messages.
- Fix `Aes128Gcm` and `Aes256Gcm` zeroizing the key of the caller when it is
  given as an `ArrayBuffer`. The encryption context now keeps and zeroizes its
  own copy of the key.
- Fix the encryption contexts of `Aes128Gcm` and `Aes256Gcm` importing an
  already zeroized key when `seal()` or `open()` is called again while the first
  call is still setting up the key. `CipherSuite` was not affected.
- Support one-stage KDFs (e.g., SHAKE128 provided by `@hpke/shake`) in the key
  schedule and the secret export interface as defined in draft-ietf-hpke-hpke.
  The behavior for the existing two-stage KDFs (HKDF) is unchanged.
- Speed up the key schedule by deriving `exporter_secret`, `key` and
  `base_nonce` concurrently, and by computing `psk_id_hash` for the empty
  `psk_id` once per `CipherSuite`.
- Move the key schedule out of `CipherSuite` into a module of its own. This is
  an internal change.

## Version 1.10.1

Released 2026-11-08

- Reject Auth and AuthPSK modes for KEMs without authentication support instead
  of silently accepting an unauthenticated sender. Reported by Bhabani Sankar
  Das (@007bsd).
- Use `XCurveNativeDhkemPrimitives` from common for DHKEM(X25519) and
  DHKEM(X448).
- Accept arbitrary-length HKDF salts in `HkdfSha256`, `HkdfSha384` and
  `HkdfSha512`.
- Reduce bundle size by using KEM/KDF/AEAD identifier and mode values directly
  instead of referencing the `KemId`, `KdfId`, `AeadId` and `Mode` objects, so
  that bundlers can drop those objects when they are not imported.
- Reduce bundle size by removing unused state and an unreachable parameter check
  from the internal encryption contexts.

## Version 1.10.0

Released 2026-11-03

- [(#811) chore(deps): bump @hpke/common to ^1.11.0.](https://github.com/dajiaji/hpke-js/pull/811)
- [(#747) refactor(dhkem): extract XCurveNativeDhkemPrimitives.](https://github.com/dajiaji/hpke-js/pull/747)
- [(#788) chore(npm): add funding field to generated package.json.](https://github.com/dajiaji/hpke-js/pull/788)
- [(#776) fix: isolate DNT npm installs from workspaces.](https://github.com/dajiaji/hpke-js/pull/776)
- [(#793) test: remove obsolete Deno skips.](https://github.com/dajiaji/hpke-js/pull/793)
- [(#782) fix(cloudflare): replace deprecated vitest pool plugin.](https://github.com/dajiaji/hpke-js/pull/782)
- [(#749) ci(fastly): add Fastly runtime tests.](https://github.com/dajiaji/hpke-js/pull/749)
- [(#750) test: add Fastly Compute runtime fixtures across packages.](https://github.com/dajiaji/hpke-js/pull/750)
- [(#781) chore(deps): remove vulnerable decompress dependency.](https://github.com/dajiaji/hpke-js/pull/781)
- [(#778) chore(bun): migrate runtime lockfiles to text format.](https://github.com/dajiaji/hpke-js/pull/778)
- [(#777) chore(deps): update test runtime dependencies.](https://github.com/dajiaji/hpke-js/pull/777)
- [(#767) chore(deps): update dependencies.](https://github.com/dajiaji/hpke-js/pull/767)

## Version 1.9.0

Released 2026-03-08

- [(#718) refactor: add test:node prepare steps and use BufferSource in HPKE interfaces.](https://github.com/dajiaji/hpke-js/pull/718)
- [(#724) chore(deps): bump TypeScript to ^5.9.3 in test and sample package.json.](https://github.com/dajiaji/hpke-js/pull/724)
- [(#725) chore: exclude CHANGES.md from JSR publish and add .npmignore to npm packages.](https://github.com/dajiaji/hpke-js/pull/725)

## Version 1.8.0

Released 2026-03-01

- [(#700) chore(npm): bump @hpke/common to 1.9.0 and use ArrayBufferLike | ArrayBufferView instead of ArrayBuffer.](https://github.com/dajiaji/hpke-js/pull/700)
- [(#694) fix: derive public key without JWK export for Firefox compatibility.](https://github.com/dajiaji/hpke-js/pull/694)
- [(#695) test(browsers): use assertion timeout instead of fixed wait in Playwright specs.](https://github.com/dajiaji/hpke-js/pull/695)
- [(#685) test(core): simplify secure curves test with deriveKeyPair.](https://github.com/dajiaji/hpke-js/pull/685)
- [(#689) chore: update dependencies and deno task scripts.](https://github.com/dajiaji/hpke-js/pull/689)
- [(#680) base: update dependency of tests.](https://github.com/dajiaji/hpke-js/pull/680)
- [(#679) base: update dependency of samples.](https://github.com/dajiaji/hpke-js/pull/679)
- [(#683) docs: pnpm & yarn native jsr & double ats.](https://github.com/dajiaji/hpke-js/pull/683)
- core: document X25519 KEM support in core package.

## Version 1.7.5

Released 2025-11-19

- core: introduce mutex to protect nonce reuse. by @panva

## Version 1.7.4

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
- [(#565) core: add deriveKeyPair test for browsers.](https://github.com/dajiaji/hpke-js/pull/565)
- [(#563) core: run secure curves test on safari.](https://github.com/dajiaji/hpke-js/pull/563)
- [(#550) core: add DhkemX25519HkdfSha256 test for browsers.](https://github.com/dajiaji/hpke-js/pull/550)

## Version 1.7.3

Released 2025-07-12

- [(#527) base: bump @noble/cipher to 1.3.0](https://github.com/dajiaji/hpke-js/pull/527)
- [(#526) base: bump @hpke/core to 1.7.3](https://github.com/dajiaji/hpke-js/pull/526)
- [(#524) base: bump @hpke/common to 1.7.3](https://github.com/dajiaji/hpke-js/pull/524)

## Version 1.7.2

Released 2025-03-09

- [(#491) Remove package-lock.json for cloudflare test.](https://github.com/dajiaji/hpke-js/pull/491)
- [(#490) Update sample.](https://github.com/dajiaji/hpke-js/pull/490)
- [(#489) Bump @hpke/common to 1.7.2.](https://github.com/dajiaji/hpke-js/pull/489)
- [(#483) Apply deno formatter/linter.](https://github.com/dajiaji/hpke-js/pull/483)
- [(#483) Fix type declaration error.](https://github.com/dajiaji/hpke-js/pull/483)

## Version 1.7.1

Released 2024-11-08

- [(#472) Bump @hpke/common to 1.7.1.](https://github.com/dajiaji/hpke-js/pull/472)

## Version 1.7.0

Released 2024-11-06

- [(#463) Disclose JsonWebKeyExtended interface from @hpke/core.](https://github.com/dajiaji/hpke-js/pull/463)
