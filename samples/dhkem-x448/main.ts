// HPKE (RFC 9180) in the base mode with DHKEM(X448, HKDF-SHA512), HKDF-SHA512
// and AES-256-GCM.
//
// The KEM is of @hpke/dhkem-x448, which runs where the Web Cryptography API
// has no X448, and the rest of the cipher suite is of @hpke/core.
import { Aes256Gcm, CipherSuite, HkdfSha512 } from "@hpke/core";
import { DhkemX448HkdfSha512 } from "@hpke/dhkem-x448";

const suite = new CipherSuite({
  kem: new DhkemX448HkdfSha512(),
  kdf: new HkdfSha512(),
  aead: new Aes256Gcm(),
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
  `DHKEM(X448, HKDF-SHA512), HKDF-SHA512, AES-256-GCM: an encapsulated key ` +
    `of ${sender.enc.byteLength} octets, a ciphertext of ${ct.byteLength} ` +
    `octets, and "${pt}".`,
);
