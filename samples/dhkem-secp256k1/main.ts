// HPKE (RFC 9180) in the base mode with DHKEM(secp256k1, HKDF-SHA256),
// HKDF-SHA256 and AES-128-GCM.
//
// The KEM is of @hpke/dhkem-secp256k1, as the Web Cryptography API has no
// secp256k1, and the rest of the cipher suite is of @hpke/core.
import { Aes128Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemSecp256k1HkdfSha256 } from "@hpke/dhkem-secp256k1";

const suite = new CipherSuite({
  kem: new DhkemSecp256k1HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes128Gcm(),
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
  `DHKEM(secp256k1, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: an encapsulated ` +
    `key of ${sender.enc.byteLength} octets, a ciphertext of ` +
    `${ct.byteLength} octets, and "${pt}".`,
);
