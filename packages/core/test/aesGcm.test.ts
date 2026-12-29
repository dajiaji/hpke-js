import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { Aes128Gcm, Aes256Gcm } from "../mod.ts";

import { onFirstImportKey } from "./utils.ts";

const NONCE = new Uint8Array(12);
const AAD = new TextEncoder().encode("aad");
const PLAINTEXT = new TextEncoder().encode("Hello world!");

describe("createEncryptionContext", () => {
  for (const aead of [new Aes128Gcm(), new Aes256Gcm()]) {
    const name = aead.keySize === 16 ? "Aes128Gcm" : "Aes256Gcm";
    const original = new Uint8Array(aead.keySize).map((_, i) => i + 1);

    describe(`of ${name} with a key shared with the caller`, () => {
      it("should not modify the key given as an ArrayBuffer", async () => {
        const key = original.slice().buffer;
        const sender = aead.createEncryptionContext(key);
        const recipient = aead.createEncryptionContext(key);
        const ct = await sender.seal(NONCE, PLAINTEXT, AAD);
        assertEquals(new Uint8Array(key), original);
        const pt = await recipient.open(NONCE, ct, AAD);
        assertEquals(new Uint8Array(pt), PLAINTEXT);
        assertEquals(new Uint8Array(key), original);
      });

      it("should not modify the key given as a view", async () => {
        const key = original.slice();
        const sender = aead.createEncryptionContext(key);
        const recipient = aead.createEncryptionContext(key);
        const ct = await sender.seal(NONCE, PLAINTEXT, AAD);
        const pt = await recipient.open(NONCE, ct, AAD);
        assertEquals(new Uint8Array(pt), PLAINTEXT);
        assertEquals(key, original);
      });

      it("should not be affected by the key modified after the creation", async () => {
        const key = original.slice();
        const sender = aead.createEncryptionContext(key.buffer);
        const recipient = aead.createEncryptionContext(original.slice());
        key.fill(0);
        const ct = await sender.seal(NONCE, PLAINTEXT, AAD);
        const pt = await recipient.open(NONCE, ct, AAD);
        assertEquals(new Uint8Array(pt), PLAINTEXT);
      });
    });

    describe(`of ${name} used concurrently`, () => {
      it("should seal with the same key while the key is being set up", async () => {
        const nonces = [1, 2, 3].map((i) => new Uint8Array(12).fill(i));
        const recipient = aead.createEncryptionContext(original.slice());
        // Start the second seal() at every timing around the completion of
        // the key setup started by the first one.
        for (let ticks = 0; ticks < 10; ticks++) {
          const ctx = aead.createEncryptionContext(original.slice());
          const { result: second, restore } = await onFirstImportKey(
            () => ctx.seal(nonces[1], PLAINTEXT, AAD),
            ticks,
          );
          const cts: ArrayBuffer[] = [];
          try {
            cts.push(await ctx.seal(nonces[0], PLAINTEXT, AAD));
            cts.push(await second);
            cts.push(await ctx.seal(nonces[2], PLAINTEXT, AAD));
          } finally {
            restore();
          }
          for (let i = 0; i < cts.length; i++) {
            const pt = await recipient.open(nonces[i], cts[i], AAD);
            assertEquals(new Uint8Array(pt), PLAINTEXT);
          }
        }
      });

      it("should seal and open in parallel from the beginning", async () => {
        const sender = aead.createEncryptionContext(original.slice());
        const recipient = aead.createEncryptionContext(original.slice());
        const nonces = [1, 2, 3, 4].map((i) => new Uint8Array(12).fill(i));
        const cts = await Promise.all(
          nonces.map((nonce) => sender.seal(nonce, PLAINTEXT, AAD)),
        );
        const pts = await Promise.all(
          cts.map((ct, i) => recipient.open(nonces[i], ct, AAD)),
        );
        for (const pt of pts) {
          assertEquals(new Uint8Array(pt), PLAINTEXT);
        }
      });
    });
  }
});
