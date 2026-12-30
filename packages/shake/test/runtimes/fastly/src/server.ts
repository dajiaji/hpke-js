import {
  Aes128Gcm,
  CipherSuite,
  DhkemP256HkdfSha256,
  DhkemP384HkdfSha384,
  DhkemP521HkdfSha512,
  KdfId,
  KemId,
} from "@hpke/core";

import {
  Shake128,
  Shake256,
  TurboShake128,
  TurboShake256,
} from "@hpke/shake";

function createKem(id: KemId) {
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

function createKdf(id: KdfId) {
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

function parseRuntimeId<T extends number>(
  value: string,
  name: string,
): T {
  const parsed = Number.parseInt(value);
  if (Number.isNaN(parsed)) {
    throw new Error(`ng: invalid ${name}`);
  }
  return parsed as T;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// Derive() of the KDF alone, which does not need the key generation of the
// Web Cryptography API.
async function derive(params: URLSearchParams): Promise<Response> {
  const kdfStr = params.get("kdf");
  const lenStr = params.get("len");
  if (kdfStr === null || lenStr === null) {
    return new Response("ng: invalid params");
  }
  try {
    const kdf = createKdf(parseRuntimeId<KdfId>(kdfStr, "kdf"));
    const len = parseRuntimeId<number>(lenStr, "len");
    return new Response(toHex(await kdf.derive(new Uint8Array(0), len)));
  } catch (e: unknown) {
    return new Response("ng: " + (e as Error).message);
  }
}

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === "/derive") {
    return await derive(url.searchParams);
  }
  if (url.pathname !== "/test") {
    return new Response("ng: invalid path");
  }
  const params = url.searchParams;
  const kemStr = params.get("kem");
  const kdfStr = params.get("kdf");
  if (kemStr === null || kdfStr === null) {
    return new Response("ng: invalid params");
  }
  let kemId: KemId;
  let kdfId: KdfId;
  try {
    kemId = parseRuntimeId<KemId>(kemStr, "kem");
    kdfId = parseRuntimeId<KdfId>(kdfStr, "kdf");
  } catch {
    return new Response("ng: invalid params");
  }
  try {
    const suite = new CipherSuite({
      kem: createKem(kemId),
      kdf: createKdf(kdfId),
      aead: new Aes128Gcm(),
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
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
