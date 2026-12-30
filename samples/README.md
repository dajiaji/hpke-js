# Samples

Each directory is a small application which uses the packages of hpke-js as they
are published. Its `main.ts` is the same file for Node.js, Deno and Bun: it runs
one scenario from the keys to the result, checks the result, and fails if it is
not the expected one.

| Sample                                                    | Packages                                        | What it does                                                         |
| --------------------------------------------------------- | ----------------------------------------------- | -------------------------------------------------------------------- |
| [core](./core/)                                           | `@hpke/core`                                    | HPKE with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM.    |
| [chacha20poly1305](./chacha20poly1305/)                   | `@hpke/chacha20poly1305`, `@hpke/core`          | HPKE with ChaCha20-Poly1305 as the AEAD.                             |
| [shake](./shake/)                                         | `@hpke/shake`, `@hpke/core`                     | HPKE with SHAKE128 as the KDF.                                       |
| [dhkem-x25519](./dhkem-x25519/)                           | `@hpke/dhkem-x25519`, `@hpke/core`              | HPKE with DHKEM(X25519, HKDF-SHA256).                                |
| [dhkem-x448](./dhkem-x448/)                               | `@hpke/dhkem-x448`, `@hpke/core`                | HPKE with DHKEM(X448, HKDF-SHA512).                                  |
| [dhkem-secp256k1](./dhkem-secp256k1/)                     | `@hpke/dhkem-secp256k1`, `@hpke/core`           | HPKE with DHKEM(secp256k1, HKDF-SHA256).                             |
| [ml-kem](./ml-kem/)                                       | `@hpke/ml-kem`, `@hpke/core`                    | HPKE with ML-KEM-768.                                                |
| [hybridkem-x-wing](./hybridkem-x-wing/)                   | `@hpke/hybridkem-x-wing`, `@hpke/core`          | HPKE with X-Wing (ML-KEM-768 and X25519).                            |
| [hybridkem-x25519-kyber768](./hybridkem-x25519-kyber768/) | `@hpke/hybridkem-x25519-kyber768`, `@hpke/core` | HPKE with X25519Kyber768Draft00, which is deprecated.                |
| [hpke-js](./hpke-js/)                                     | `hpke-js` (`@hpke/hpke-js` on JSR)              | HPKE with a cipher suite which is chosen by identifiers.             |
| [cose](./cose/)                                           | `@hpke/cose`                                    | COSE-HPKE: a COSE_Encrypt0 and a COSE_Encrypt with HPKE-3.           |
| [jose](./jose/)                                           | `@hpke/jose`                                    | JOSE-HPKE: JWE Integrated Encryption and Key Encryption with HPKE-3. |
| [ohttp](./ohttp/)                                         | `@hpke/ohttp`, `@hpke/core`                     | Oblivious HTTP: a request through a relay and a gateway, in memory.  |

## Running a sample

A sample depends on nothing outside its directory: copy the directory, or run it
where it is.

```sh
cd samples/core

# Node.js 22.18 or later, which runs TypeScript directly
npm install
node main.ts

# Deno
deno run main.ts

# Bun
bun install
bun main.ts
```

Node.js and Bun take the packages from npm, as `package.json` says, and Deno
takes them from JSR, as `deno.json` says. Inside this repository, Deno warns
that the `deno.json` of the sample is not a member of the workspace: the sample
is not one on purpose, so that it uses the published packages and not the
sources.

The samples are written for the latest published versions. On the main branch,
the README of a package may describe changes which are not published yet.

## For maintainers

`deno task test:samples` runs every sample on the three runtimes, each in a
directory of its own outside the repository, and checks that the `package.json`
and the `deno.json` of a sample ask for the same packages in the same ranges.
`deno task test:samples --runtime=node,bun core jose` runs some of them.

- The ranges are `^` ranges from the version which the sample was written for. A
  range needs a change only when a release is not in it any more: a new major
  version, or a new minor version of a `0.x` package. Then the sample is updated
  with the range, in `package.json` and in `deno.json`.
- Deno does not take a version which was published less than 24 hours ago (its
  minimum dependency age). Until then `deno task test:samples` does not run on
  Deno a sample which needs that version: it lists the sample as not run, and
  does not fail. Run it again a day after the release, or wait for the weekly
  run of the CI.
- No lock file is tracked: a sample has to run with the latest versions which
  its ranges allow.
- `hpke-js` is `@hpke/hpke-js` on JSR. The sample imports `hpke-js`, and its
  `deno.json` maps the name to the package of JSR.
