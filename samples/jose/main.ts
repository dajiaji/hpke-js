// JOSE-HPKE (draft-ietf-jose-hpke-encrypt) with HPKE-3, which is
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM: a message in a JWE
// of JWE Integrated Encryption, which HPKE encrypts for one recipient, and in
// a JWE of JWE Key Encryption, where HPKE encrypts the key of the content for
// each recipient (HPKE-3-KE).
//
// @hpke/jose has a function for each algorithm: an application takes only the
// ones which it uses.
import { Aes128Gcm, createJoseHpke3, createJoseHpke3Ke } from "@hpke/jose";

const message = "Hello world!";

// JWE Integrated Encryption: the recipient generates a key pair, and shares
// the public key with the sender.
const enc0 = createJoseHpke3();
const rkp0 = await enc0.generateKemKeyPair();

// The sender encrypts a message, and shares the JWE, which is in the JWE
// Compact Serialization, with the recipient.
const compact = await enc0.seal(
  rkp0.publicKey,
  new TextEncoder().encode(message),
);

// The recipient decrypts it with the key pair.
const pt0 = new TextDecoder().decode(await enc0.open(rkp0, compact));

// JWE Key Encryption: the content is encrypted with AES-128-GCM, and its key
// with HPKE for the recipient. The JWE is in a JWE JSON Serialization.
const enc = createJoseHpke3Ke(new Aes128Gcm());
const rkp = await enc.generateKemKeyPair();
const json = await enc.seal(
  [{ recipientPublicKey: rkp.publicKey }],
  new TextEncoder().encode(message),
);
const pt = new TextDecoder().decode(await enc.open(rkp, json));

// Only this sample has all of them: it checks that they are the same.
if (pt0 !== message || pt !== message) {
  throw new Error("The decrypted message differs.");
}
console.log(
  `HPKE-3: a JWE of ${compact.length} characters, and "${pt0}".`,
);
console.log(
  `HPKE-3-KE: a JWE of ${JSON.stringify(json).length} characters as JSON, ` +
    `and "${pt}".`,
);
