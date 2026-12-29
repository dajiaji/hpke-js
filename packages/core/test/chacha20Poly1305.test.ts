import {
  assertEquals,
  assertFalse,
  assertInstanceOf,
  assertRejects,
} from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { hexToBytes, loadSubtleCrypto } from "@hpke/common";
import {
  AeadId,
  Chacha20Poly1305,
  CipherSuite,
  DhkemP256HkdfSha256,
  HkdfSha256,
  KdfId,
  KemId,
  NotSupportedError,
  SealError,
} from "../mod.ts";

import { isChacha20Poly1305Supported, onFirstImportKey } from "./utils.ts";

const NOT_SUPPORTED_MESSAGE =
  "ChaCha20-Poly1305 is not supported by the Web Cryptography API of this runtime";

// RFC 8439 Section 2.8.2
const KEY = hexToBytes(
  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
);
const NONCE = hexToBytes("070000004041424344454647");
const AAD = hexToBytes("50515253c0c1c2c3c4c5c6c7");
const PLAINTEXT = new TextEncoder().encode(
  "Ladies and Gentlemen of the class of '99: If I could offer you only " +
    "one tip for the future, sunscreen would be it.",
);
const CIPHERTEXT = hexToBytes(
  "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
    "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd060" +
    "0691",
);

// Makes importKey() of the Web Cryptography API fail while fn is running,
// as it does on the runtimes without ChaCha20-Poly1305.
async function withoutImportKey(
  fn: () => Promise<void>,
  error: Error = new TypeError("'raw-secret' is not a valid enum value"),
): Promise<void> {
  const api = await loadSubtleCrypto() as unknown as Record<string, unknown>;
  api.importKey = () => Promise.reject(error);
  try {
    await fn();
  } finally {
    delete api.importKey;
  }
}

describe("Chacha20Poly1305", () => {
  describe("with valid parameters", () => {
    it("should have a correct AEAD object", () => {
      const aead = new Chacha20Poly1305();
      assertEquals(typeof aead, "object");
      assertEquals(aead.id, AeadId.Chacha20Poly1305);
      assertEquals(aead.id, 0x0003);
      assertEquals(aead.keySize, 32);
      assertEquals(aead.nonceSize, 12);
      assertEquals(aead.tagSize, 16);
    });
  });
});

describe("createEncryptionContext", () => {
  describe("with the test vector of RFC 8439", () => {
    it("should seal as demonstrated", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      const ct = await ctx.seal(NONCE, PLAINTEXT, AAD);
      assertEquals(new Uint8Array(ct), CIPHERTEXT);
    });

    it("should open as demonstrated", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      const pt = await ctx.open(NONCE, CIPHERTEXT, AAD);
      assertEquals(new Uint8Array(pt), PLAINTEXT);
    });

    it("should seal and open repeatedly with the same context", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      for (let i = 0; i < 3; i++) {
        const ct = await ctx.seal(NONCE, PLAINTEXT, AAD);
        assertEquals(new Uint8Array(ct), CIPHERTEXT);
        const pt = await ctx.open(NONCE, ct, AAD);
        assertEquals(new Uint8Array(pt), PLAINTEXT);
      }
    });

    it("should accept an ArrayBuffer and a view with an offset", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const buf = new Uint8Array(KEY.length + 3);
      buf.set(KEY, 3);
      const fromView = new Chacha20Poly1305().createEncryptionContext(
        buf.subarray(3),
      );
      assertEquals(
        new Uint8Array(await fromView.seal(NONCE, PLAINTEXT, AAD)),
        CIPHERTEXT,
      );
      const fromBuffer = new Chacha20Poly1305().createEncryptionContext(
        KEY.slice().buffer,
      );
      assertEquals(
        new Uint8Array(
          await fromBuffer.seal(
            NONCE.slice().buffer,
            PLAINTEXT.slice().buffer,
            AAD.slice().buffer,
          ),
        ),
        CIPHERTEXT,
      );
    });
  });

  describe("with invalid parameters", () => {
    it("should reject a modified ciphertext", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      const ct = CIPHERTEXT.slice();
      ct[0] ^= 0x01;
      await assertRejects(() => ctx.open(NONCE, ct, AAD));
    });

    it("should reject a modified tag", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      const ct = CIPHERTEXT.slice();
      ct[ct.length - 1] ^= 0x01;
      await assertRejects(() => ctx.open(NONCE, ct, AAD));
    });

    it("should reject a modified aad", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      const aad = AAD.slice();
      aad[0] ^= 0x01;
      await assertRejects(() => ctx.open(NONCE, CIPHERTEXT, aad));
    });

    it("should reject a key with an invalid length, not as unsupported", async () => {
      const ctx = new Chacha20Poly1305().createEncryptionContext(
        new Uint8Array(16),
      );
      const e = await assertRejects(() => ctx.seal(NONCE, PLAINTEXT, AAD));
      if (await isChacha20Poly1305Supported()) {
        assertFalse(e instanceof NotSupportedError);
      }
    });
  });

  describe("with a key shared with the caller", () => {
    it("should not modify the key given as an ArrayBuffer", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const key = KEY.slice().buffer;
      const aead = new Chacha20Poly1305();
      const sender = aead.createEncryptionContext(key);
      const recipient = aead.createEncryptionContext(key);
      const ct = await sender.seal(NONCE, PLAINTEXT, AAD);
      assertEquals(new Uint8Array(key), KEY);
      const pt = await recipient.open(NONCE, ct, AAD);
      assertEquals(new Uint8Array(pt), PLAINTEXT);
      assertEquals(new Uint8Array(key), KEY);
    });

    it("should not be affected by the key modified after the creation", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const key = KEY.slice();
      const ctx = new Chacha20Poly1305().createEncryptionContext(key.buffer);
      key.fill(0);
      const ct = await ctx.seal(NONCE, PLAINTEXT, AAD);
      assertEquals(new Uint8Array(ct), CIPHERTEXT);
    });

    it("should accept a resizable ArrayBuffer", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      // Ignored by the runtimes without resizable ArrayBuffers.
      const key = new (ArrayBuffer as unknown as new (
        length: number,
        options: { maxByteLength: number },
      ) => ArrayBuffer)(32, { maxByteLength: 64 });
      new Uint8Array(key).set(KEY);
      const ctx = new Chacha20Poly1305().createEncryptionContext(key);
      const ct = await ctx.seal(NONCE, PLAINTEXT, AAD);
      assertEquals(new Uint8Array(ct), CIPHERTEXT);
    });
  });

  describe("used concurrently", () => {
    it("should seal with the same key while the key is being set up", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const aead = new Chacha20Poly1305();
      const nonces = [1, 2, 3].map((i) => new Uint8Array(12).fill(i));
      const recipient = aead.createEncryptionContext(KEY.slice());
      // Start the second seal() at every timing around the completion of the
      // key setup started by the first one.
      for (let ticks = 0; ticks < 10; ticks++) {
        const ctx = aead.createEncryptionContext(KEY.slice());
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

    it("should reject all the calls waiting for the key and recover", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      await withoutImportKey(async () => {
        const results = await Promise.allSettled([
          ctx.seal(NONCE, PLAINTEXT, AAD),
          ctx.seal(NONCE, PLAINTEXT, AAD),
        ]);
        for (const r of results) {
          assertEquals(r.status, "rejected");
          assertInstanceOf(
            (r as PromiseRejectedResult).reason,
            NotSupportedError,
          );
        }
      });
      const ct = await ctx.seal(NONCE, PLAINTEXT, AAD);
      assertEquals(new Uint8Array(ct), CIPHERTEXT);
    });
  });

  describe("on a runtime without ChaCha20-Poly1305", () => {
    it("should reject to seal with NotSupportedError", async () => {
      await withoutImportKey(async () => {
        const ctx = new Chacha20Poly1305().createEncryptionContext(
          KEY.slice(),
        );
        await assertRejects(
          () => ctx.seal(NONCE, PLAINTEXT, AAD),
          NotSupportedError,
          NOT_SUPPORTED_MESSAGE,
        );
      });
    });

    it("should reject with NotSupportedError for an unrecognized name", async () => {
      const error = new Error("Unrecognized name.");
      error.name = "NotSupportedError";
      await withoutImportKey(async () => {
        const ctx = new Chacha20Poly1305().createEncryptionContext(
          KEY.slice(),
        );
        await assertRejects(
          () => ctx.seal(NONCE, PLAINTEXT, AAD),
          NotSupportedError,
          NOT_SUPPORTED_MESSAGE,
        );
      }, error);
    });

    it("should reject to open with NotSupportedError", async () => {
      await withoutImportKey(async () => {
        const ctx = new Chacha20Poly1305().createEncryptionContext(
          KEY.slice(),
        );
        await assertRejects(
          () => ctx.open(NONCE, CIPHERTEXT, AAD),
          NotSupportedError,
          NOT_SUPPORTED_MESSAGE,
        );
      });
    });

    it("should not convert the other errors to NotSupportedError", async () => {
      const api = await loadSubtleCrypto() as unknown as Record<
        string,
        unknown
      >;
      api.importKey = () => Promise.reject(new RangeError("something else"));
      try {
        const ctx = new Chacha20Poly1305().createEncryptionContext(
          KEY.slice(),
        );
        await assertRejects(
          () => ctx.seal(NONCE, PLAINTEXT, AAD),
          RangeError,
          "something else",
        );
      } finally {
        delete api.importKey;
      }
    });

    it("should work once the key gets importable", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const ctx = new Chacha20Poly1305().createEncryptionContext(KEY.slice());
      await withoutImportKey(async () => {
        await assertRejects(
          () => ctx.seal(NONCE, PLAINTEXT, AAD),
          NotSupportedError,
        );
      });
      // The raw key must survive a failed import.
      const ct = await ctx.seal(NONCE, PLAINTEXT, AAD);
      assertEquals(new Uint8Array(ct), CIPHERTEXT);
    });

    it("should tell that it is not supported through CipherSuite", async () => {
      const suite = new CipherSuite({
        kem: new DhkemP256HkdfSha256(),
        kdf: new HkdfSha256(),
        aead: new Chacha20Poly1305(),
      });
      const rkp = await suite.kem.generateKeyPair();
      const sender = await suite.createSenderContext({
        recipientPublicKey: rkp.publicKey,
      });
      await withoutImportKey(async () => {
        const e = await assertRejects(
          () => sender.seal(new TextEncoder().encode("Hello world!").buffer),
          SealError,
          NOT_SUPPORTED_MESSAGE,
        );
        assertInstanceOf(e, SealError);
      });
    });
  });
});

describe("CipherSuite", () => {
  describe("constructor with Chacha20Poly1305", () => {
    it("should have a correct ciphersuite", () => {
      const suite = new CipherSuite({
        kem: new DhkemP256HkdfSha256(),
        kdf: new HkdfSha256(),
        aead: new Chacha20Poly1305(),
      });
      assertEquals(suite.kem.id, KemId.DhkemP256HkdfSha256);
      assertEquals(suite.kdf.id, KdfId.HkdfSha256);
      assertEquals(suite.aead.id, AeadId.Chacha20Poly1305);
      assertEquals(suite.aead.id, 0x0003);
    });
  });

  describe("A README example of Chacha20Poly1305", () => {
    it("should work normally", async () => {
      if (!await isChacha20Poly1305Supported()) {
        return;
      }
      const suite = new CipherSuite({
        kem: new DhkemP256HkdfSha256(),
        kdf: new HkdfSha256(),
        aead: new Chacha20Poly1305(),
      });
      const rkp = await suite.kem.generateKeyPair();

      const sender = await suite.createSenderContext({
        recipientPublicKey: rkp.publicKey,
      });
      const recipient = await suite.createRecipientContext({
        recipientKey: rkp,
        enc: sender.enc,
      });
      assertEquals(sender.enc.byteLength, suite.kem.encSize);

      for (const msg of ["Hello world!", "Hello again!"]) {
        const ct = await sender.seal(new TextEncoder().encode(msg).buffer);
        const pt = await recipient.open(ct);
        assertEquals(new TextDecoder().decode(pt), msg);
      }
    });
  });
});
