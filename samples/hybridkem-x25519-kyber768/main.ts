// HPKE (RFC 9180) in the base mode with X25519Kyber768Draft00, HKDF-SHA256
// and AES-256-GCM.
//
// The KEM is of @hpke/hybridkem-x25519-kyber768, which is deprecated: use
// X-Wing of @hpke/hybridkem-x-wing instead (see ../hybridkem-x-wing). The rest
// of the cipher suite is of @hpke/core.
import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { HybridkemX25519Kyber768 } from "@hpke/hybridkem-x25519-kyber768";

const suite = new CipherSuite({
  kem: new HybridkemX25519Kyber768(),
  kdf: new HkdfSha256(),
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
  `X25519Kyber768Draft00, HKDF-SHA256, AES-256-GCM: an encapsulated key of ` +
    `${sender.enc.byteLength} octets, a ciphertext of ${ct.byteLength} ` +
    `octets, and "${pt}".`,
);
