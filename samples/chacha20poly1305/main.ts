// HPKE (RFC 9180) in the base mode with ChaCha20-Poly1305 as the AEAD, which
// the Web Cryptography API does not have on every runtime.
//
// The AEAD is of @hpke/chacha20poly1305, and the rest of the cipher suite is
// of @hpke/core.
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";

const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Chacha20Poly1305(),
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
  `DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305: an ` +
    `encapsulated key of ${sender.enc.byteLength} octets, a ciphertext of ` +
    `${ct.byteLength} octets, and "${pt}".`,
);
