// COSE-HPKE (draft-ietf-cose-hpke) with HPKE-3, which is DHKEM(X25519,
// HKDF-SHA256), HKDF-SHA256 and AES-128-GCM: a message in a COSE_Encrypt0,
// which HPKE encrypts for one recipient, and in a COSE_Encrypt, where HPKE
// encrypts the key of the content for each recipient (HPKE-3-KE).
//
// @hpke/cose has a function for each algorithm: an application takes only the
// ones which it uses.
import { Aes128Gcm, createCoseHpke3, createCoseHpke3Ke } from "@hpke/cose";

const message = "Hello world!";

// COSE_Encrypt0: the recipient generates a key pair, and shares the public
// key with the sender.
const enc0 = createCoseHpke3();
const rkp0 = await enc0.generateKemKeyPair();

// The sender encrypts a message, and shares the COSE_Encrypt0 with the
// recipient.
const coseEncrypt0 = await enc0.seal(
  rkp0.publicKey,
  new TextEncoder().encode(message),
);

// The recipient decrypts it with the key pair.
const pt0 = new TextDecoder().decode(await enc0.open(rkp0, coseEncrypt0));

// COSE_Encrypt: the content is encrypted with AES-128-GCM, and its key with
// HPKE for the recipient.
const enc = createCoseHpke3Ke(new Aes128Gcm());
const rkp = await enc.generateKemKeyPair();
const coseEncrypt = await enc.seal(
  [{ recipientPublicKey: rkp.publicKey }],
  new TextEncoder().encode(message),
);
const pt = new TextDecoder().decode(await enc.open(rkp, coseEncrypt));

// Only this sample has all of them: it checks that they are the same.
if (pt0 !== message || pt !== message) {
  throw new Error("The decrypted message differs.");
}
console.log(
  `HPKE-3: a COSE_Encrypt0 of ${coseEncrypt0.length} octets, and "${pt0}".`,
);
console.log(
  `HPKE-3-KE: a COSE_Encrypt of ${coseEncrypt.length} octets, and "${pt}".`,
);
