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

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname !== "/test") {
    return new Response("ng: invalid path");
  }
  const params = url.searchParams;
  const kemStr = params.get("kem");
  const kdfStr = params.get("kdf");
  if (kemStr === null || kdfStr === null) {
    return new Response("ng: invalid params");
  }
  const kem = Number.parseInt(kemStr);
  const kdf = Number.parseInt(kdfStr);
  const aead = new Aes128Gcm();
  if (Number.isNaN(kem) || Number.isNaN(kdf)) {
    return new Response("ng: invalid params");
  }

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
    if ("hello world!" !== new TextDecoder().decode(pt)) {
      return new Response("ng");
    }
  } catch (e: unknown) {
    return new Response("ng: " + (e instanceof Error ? e.message : String(e)));
  }
  return new Response("ok");
}
