<h1 align="center">@hpke/shake</h1>

<div align="center">
<a href="https://www.npmjs.com/package/@hpke/shake"><img src="https://img.shields.io/npm/v/@hpke/shake" alt="npm"/></a>
<a href="https://jsr.io/@hpke/shake"><img src="https://jsr.io/badges/@hpke/shake" alt="JSR"/></a>
</div>

<div align="center">
A TypeScript <a href="https://datatracker.ietf.org/doc/html/rfc9180">Hybrid Public Key Encryption (HPKE)</a> module extension for the SHAKE and TurboSHAKE one-stage KDFs defined in <a href="https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/">draft-ietf-hpke-pq</a>.</div>
<p></p>

## Index

- [Supported KDFs](#supported-kdfs)
- [Installation](#installation)
- [Usage](#usage)
- [Contributing](#contributing)

## Supported KDFs

| KDF           | ID     | Nh | Class           |
| ------------- | ------ | -- | --------------- |
| SHAKE128      | 0x0010 | 32 | `Shake128`      |
| SHAKE256      | 0x0011 | 64 | `Shake256`      |
| TurboSHAKE128 | 0x0012 | 32 | `TurboShake128` |
| TurboSHAKE256 | 0x0013 | 64 | `TurboShake256` |

These are one-stage KDFs: they provide a single `Derive()` function instead of
`Extract()` and `Expand()`, and are used with the key schedule for one-stage
KDFs defined in
[draft-ietf-hpke-hpke](https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/).
They can be combined with any KEM and AEAD.

This package is based on draft-ietf-hpke-pq-05 and draft-ietf-hpke-hpke-06,
which are still work in progress. The interface and the outputs may change until
they are published as RFCs.

## Installation

`@hpke/shake` need to be used with
[@hpke/core](https://github.com/dajiaji/hpke-js/blob/main/packages/core/README.md),
which can be installed in the same manner as desribed below.

### Node.js

```sh
# Using npm:
npm install @hpke/shake
# Using jsr:
npx jsr add @hpke/shake
```

### Deno

```sh
deno add jsr:@hpke/shake
```

## Usage

```ts
import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256 } from "@hpke/core";
import { Shake128 } from "@hpke/shake";

async function doHpke() {
  // setup
  const suite = new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new Shake128(),
    aead: new Aes128Gcm(),
  });

  const rkp = await suite.kem.generateKeyPair();

  const sender = await suite.createSenderContext({
    recipientPublicKey: rkp.publicKey,
  });

  const recipient = await suite.createRecipientContext({
    recipientKey: rkp.privateKey,
    enc: sender.enc,
  });

  // encrypt
  const ct = await sender.seal(new TextEncoder().encode("Hello world!"));

  // decrypt
  const pt = await recipient.open(ct);

  // Hello world!
  console.log(new TextDecoder().decode(pt));
}

try {
  doHpke();
} catch (err: unknown) {
  console.log("Error: ", err as Error);
}
```

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
