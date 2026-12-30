import { assertEquals, assertRejects, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import type { AeadInterface, KdfInterface, KemInterface } from "@hpke/common";
import {
  hexToBytes,
  InvalidParamError,
  isOneStageKdf,
  NotSupportedError,
} from "@hpke/common";
import {
  Aes128Gcm,
  Aes256Gcm,
  CipherSuite,
  DhkemP256HkdfSha256,
  DhkemP384HkdfSha384,
  DhkemX25519HkdfSha256,
  DhkemX448HkdfSha512,
  ExportOnly,
  HkdfSha256,
} from "@hpke/core";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { XWing } from "@hpke/hybridkem-x-wing";
import { MlKem1024 } from "@hpke/ml-kem";

import { Shake128, Shake256, TurboShake128, TurboShake256 } from "../mod.ts";
import { getPath } from "./utils.ts";

interface TestVector {
  mode: number;
  kem_id: number;
  kdf_id: number;
  aead_id: number;
  info: string;
  ikmE: string;
  ikmR: string;
  skRm: string;
  pkRm: string;
  enc: string;
  shared_secret: string;
  suite_id: string;
  key: string;
  base_nonce: string;
  exporter_secret: string;
  encryptions: Array<{ aad: string; ct: string; nonce: string; pt: string }>;
  exports: Array<
    { exporter_context: string; L: number; exported_value: string }
  >;
}

const KEMS: Record<number, () => KemInterface> = {
  0x0010: () => new DhkemP256HkdfSha256(),
  0x0011: () => new DhkemP384HkdfSha384(),
  0x0020: () => new DhkemX25519HkdfSha256(),
  0x0021: () => new DhkemX448HkdfSha512(),
  0x0042: () => new MlKem1024(),
  0x647a: () => new XWing(),
};

// The KEMs whose DeriveKeyPair() does not follow draft-ietf-hpke-pq yet, which
// derives the seed with SHAKE256.LabeledDerive(): their keys are imported from
// skRm and pkRm, and the rest of the vector is checked.
const KEMS_WITHOUT_PQ_DERIVE_KEY_PAIR = [0x0042, 0x647a];

const KDFS: Record<number, () => KdfInterface> = {
  0x0010: () => new Shake128(),
  0x0011: () => new Shake256(),
  0x0012: () => new TurboShake128(),
  0x0013: () => new TurboShake256(),
};

const AEADS: Record<number, () => AeadInterface> = {
  0x0001: () => new Aes128Gcm(),
  0x0002: () => new Aes256Gcm(),
  0x0003: () => new Chacha20Poly1305(),
};

function buf(hex: string): ArrayBuffer {
  return hexToBytes(hex).buffer as ArrayBuffer;
}

function hex(b: ArrayBuffer): string {
  return Array.from(new Uint8Array(b))
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const ALL_KDFS = [
  { name: "Shake128", create: KDFS[0x0010], id: 0x0010, hashSize: 32 },
  { name: "Shake256", create: KDFS[0x0011], id: 0x0011, hashSize: 64 },
  { name: "TurboShake128", create: KDFS[0x0012], id: 0x0012, hashSize: 32 },
  { name: "TurboShake256", create: KDFS[0x0013], id: 0x0013, hashSize: 64 },
];

describe("draft-ietf-hpke-pq test vectors", () => {
  const vectors: TestVector[] = JSON.parse(
    Deno.readTextFileSync(
      getPath("../../../test/vectors/hpke-pq-test-vectors.json"),
    ),
  );
  // The vectors for the KEMs which are not implemented yet (MLKEM768-P256)
  // and the ones for the two-stage KDFs are not tested here.
  const targets = vectors.filter((v) =>
    v.kdf_id in KDFS && v.kem_id in KEMS && v.aead_id in AEADS
  );

  it("should cover all of the one-stage KDFs", () => {
    assertEquals(
      targets.map((v) => v.kdf_id).sort(),
      [0x0010, 0x0011, 0x0011, 0x0012, 0x0013, 0x0013],
    );
  });

  for (const v of targets) {
    it(`should conform to kem=${v.kem_id}, kdf=${v.kdf_id}, aead=${v.aead_id}`, async () => {
      assertEquals(v.mode, 0);
      const suite = new CipherSuite({
        kem: KEMS[v.kem_id](),
        kdf: KDFS[v.kdf_id](),
        aead: AEADS[v.aead_id](),
      });
      const info = buf(v.info);
      let recipientPublicKey: CryptoKey;
      if (KEMS_WITHOUT_PQ_DERIVE_KEY_PAIR.includes(v.kem_id)) {
        recipientPublicKey = await suite.kem.importKey(
          "raw",
          buf(v.pkRm),
          true,
        );
      } else {
        const rkp = await suite.kem.deriveKeyPair(buf(v.ikmR));
        recipientPublicKey = rkp.publicKey;
      }
      assertEquals(
        hex(await suite.kem.serializePublicKey(recipientPublicKey)),
        v.pkRm,
      );

      const sender = await suite.createSenderContext({
        info,
        recipientPublicKey,
        ekm: buf(v.ikmE),
      });
      assertEquals(hex(sender.enc), v.enc);
      const recipient = await suite.createRecipientContext({
        info,
        recipientKey: await suite.kem.importKey("raw", buf(v.skRm), false),
        enc: buf(v.enc),
      });

      for (const e of v.encryptions) {
        const ct = await sender.seal(buf(e.pt), buf(e.aad));
        assertEquals(hex(ct), e.ct);
        assertEquals(hex(await recipient.open(buf(e.ct), buf(e.aad))), e.pt);
      }
      for (const e of v.exports) {
        const ctx = buf(e.exporter_context);
        assertEquals(hex(await sender.export(ctx, e.L)), e.exported_value);
        assertEquals(hex(await recipient.export(ctx, e.L)), e.exported_value);
      }
    });
  }
});

describe("Derive", () => {
  it("should conform to SHAKE128 of FIPS 202", async () => {
    assertEquals(
      hex(await new Shake128().derive(new Uint8Array(0), 32)),
      "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
    );
  });

  it("should conform to SHAKE256 of FIPS 202", async () => {
    assertEquals(
      hex(await new Shake256().derive(new Uint8Array(0), 32)),
      "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
    );
  });

  it("should conform to TurboSHAKE128 of RFC 9861", async () => {
    assertEquals(
      hex(await new TurboShake128().derive(new Uint8Array(0), 32)),
      "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c",
    );
  });

  it("should conform to TurboSHAKE256 of RFC 9861", async () => {
    assertEquals(
      hex(await new TurboShake256().derive(new Uint8Array(0), 64)),
      "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db" +
        "11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0",
    );
  });

  it("should reject an output length which cannot be encoded", async () => {
    await assertRejects(
      () => new Shake128().derive(new Uint8Array(0), 65536),
      InvalidParamError,
    );
  });
});

for (const k of ALL_KDFS) {
  describe(k.name, () => {
    it("should have the registered parameters", () => {
      const kdf = k.create();
      assertEquals(kdf.id, k.id);
      assertEquals(kdf.hashSize, k.hashSize);
      assertEquals(isOneStageKdf(kdf), true);
      assertEquals(isOneStageKdf(new HkdfSha256()), false);
    });

    it("should not support the two-stage functions", async () => {
      const kdf = k.create();
      const e = new Uint8Array(0);
      assertThrows(() => kdf.buildLabeledIkm(e, e), NotSupportedError);
      assertThrows(() => kdf.buildLabeledInfo(e, e, 1), NotSupportedError);
      await assertRejects(() => kdf.extract(e, e), NotSupportedError);
      await assertRejects(() => kdf.expand(e, e, 1), NotSupportedError);
      await assertRejects(
        () => kdf.extractAndExpand(e, e, e, 1),
        NotSupportedError,
      );
      await assertRejects(() => kdf.labeledExtract(e, e, e), NotSupportedError);
      await assertRejects(
        () => kdf.labeledExpand(e, e, e, 1),
        NotSupportedError,
      );
    });

    it("should work in the PSK mode", async () => {
      const suite = new CipherSuite({
        kem: new DhkemP256HkdfSha256(),
        kdf: k.create(),
        aead: new Aes128Gcm(),
      });
      const rkp = await suite.kem.generateKeyPair();
      const psk = {
        id: new TextEncoder().encode("our-pre-shared-key-id"),
        key: new Uint8Array(32).fill(7),
      };
      const sender = await suite.createSenderContext({
        recipientPublicKey: rkp.publicKey,
        psk,
      });
      const recipient = await suite.createRecipientContext({
        recipientKey: rkp,
        enc: sender.enc,
        psk,
      });
      const pt = new TextEncoder().encode("Hello world!");
      const ct = await sender.seal(pt);
      assertEquals(new Uint8Array(await recipient.open(ct)), pt);

      // A different PSK must not be accepted.
      const other = await suite.createRecipientContext({
        recipientKey: rkp,
        enc: sender.enc,
        psk: { id: psk.id, key: new Uint8Array(32).fill(8) },
      });
      await assertRejects(() => other.open(ct));
    });

    it("should work with ExportOnly", async () => {
      const suite = new CipherSuite({
        kem: new DhkemP256HkdfSha256(),
        kdf: k.create(),
        aead: new ExportOnly(),
      });
      const rkp = await suite.kem.generateKeyPair();
      const sender = await suite.createSenderContext({
        recipientPublicKey: rkp.publicKey,
      });
      const recipient = await suite.createRecipientContext({
        recipientKey: rkp,
        enc: sender.enc,
      });
      const ctx = new TextEncoder().encode("ctx");
      const exported = await sender.export(ctx, 48);
      assertEquals(exported.byteLength, 48);
      assertEquals(await recipient.export(ctx, 48), exported);
    });

    it("should reject info longer than 65,535 bytes", async () => {
      const suite = new CipherSuite({
        kem: new DhkemP256HkdfSha256(),
        kdf: k.create(),
        aead: new Aes128Gcm(),
      });
      const rkp = await suite.kem.generateKeyPair();
      await assertRejects(
        () =>
          suite.createSenderContext({
            recipientPublicKey: rkp.publicKey,
            info: new Uint8Array(65536),
          }),
        InvalidParamError,
      );
    });
  });
}
