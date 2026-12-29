// HPKE (RFC 9180) in the base mode with a cipher suite which is chosen by the
// identifiers of the KEM, the KDF and the AEAD: DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256 and AES-128-GCM.
//
// hpke-js has every algorithm, and takes identifiers. With @hpke/core and the
// packages of the algorithms, an application takes only the ones which it
// uses, as instances (see ../dhkem-x25519). On JSR, hpke-js is @hpke/hpke-js:
// deno.json maps the name to it.
import { AeadId, CipherSuite, KdfId, KemId } from "hpke-js";

const suite = new CipherSuite({
  kem: KemId.DhkemX25519HkdfSha256,
  kdf: KdfId.HkdfSha256,
  aead: AeadId.Aes128Gcm,
});

// The recipient generates a key pair, and shares the public key with the
// sender.
const rkp = await suite.kem.generateKeyPair();

// The sender encrypts a message, and shares the ciphertext and the
// encapsulated key (sender.enc) with the recipient.
const message = "Hello world!";
const sender = await suite.createSenderContext({
  recipientPublicKey: rkp.publicKey,
});
const ct = await sender.seal(new TextEncoder().encode(message));

// The recipient decrypts the ciphertext with the private key.
const recipient = await suite.createRecipientContext({
  recipientKey: rkp.privateKey,
  enc: sender.enc,
});
const pt = new TextDecoder().decode(await recipient.open(ct));

// Only this sample has both of them: it checks that they are the same.
if (pt !== message) {
  throw new Error("The decrypted message differs.");
}
console.log(
  `DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: an encapsulated ` +
    `key of ${sender.enc.byteLength} octets, a ciphertext of ` +
    `${ct.byteLength} octets, and "${pt}".`,
);
