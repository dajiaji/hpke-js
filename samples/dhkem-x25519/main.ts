// HPKE (RFC 9180) in the base mode with DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256 and AES-128-GCM.
//
// The KEM is of @hpke/dhkem-x25519, which runs where the Web Cryptography API
// has no X25519, and the rest of the cipher suite is of @hpke/core.
import { Aes128Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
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
  `DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: an encapsulated ` +
    `key of ${sender.enc.byteLength} octets, a ciphertext of ` +
    `${ct.byteLength} octets, and "${pt}".`,
);
