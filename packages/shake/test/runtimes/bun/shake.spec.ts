import { expect, test } from "bun:test";

import type { KdfInterface, KemInterface } from "@hpke/core";

import {
  Aes128Gcm,
  CipherSuite,
  DhkemP256HkdfSha256,
  DhkemP384HkdfSha384,
  DhkemP521HkdfSha512,
  KdfId,
  KemId,
} from "@hpke/core";

import { Shake128, Shake256, TurboShake128, TurboShake256 } from "@hpke/shake";

function createKem(id: number): KemInterface {
  switch (id) {
    case KemId.DhkemP256HkdfSha256:
      return new DhkemP256HkdfSha256();
    case KemId.DhkemP384HkdfSha384:
      return new DhkemP384HkdfSha384();
    case KemId.DhkemP521HkdfSha512:
      return new DhkemP521HkdfSha512();
    default:
      break;
  }
  throw new Error("ng: invalid kem");
}

function createKdf(id: number): KdfInterface {
  switch (id) {
    case KdfId.Shake128:
      return new Shake128();
    case KdfId.Shake256:
      return new Shake256();
    case KdfId.TurboShake128:
      return new TurboShake128();
    case KdfId.TurboShake256:
      return new TurboShake256();
    default:
      break;
  }
  throw new Error("ng: invalid kdf");
}

test("bun - normal cases", async () => {
  const aead = new Aes128Gcm();
  for (const kem of [0x0010, 0x0011, 0x0012]) {
    for (const kdf of [0x0010, 0x0011, 0x0012, 0x0013]) {
      try {
        const suite = new CipherSuite({
          kem: createKem(kem),
          kdf: createKdf(kdf),
          aead: aead,
        });
        const rkp = await suite.kem.generateKeyPair();
        const sender = await suite.createSenderContext({
          recipientPublicKey: rkp.publicKey,
        });
        const recipient = await suite.createRecipientContext({
          recipientKey: rkp,
          enc: sender.enc,
        });
        const ct = await sender.seal(new TextEncoder().encode("hello world!"));
        const pt = await recipient.open(ct);
        expect(new TextDecoder().decode(pt)).toBe("hello world!");
      } catch (e: unknown) {
        expect().fail("ng: " + (e as Error).message);
      }
    }
  }
});
