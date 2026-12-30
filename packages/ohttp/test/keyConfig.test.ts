import { assertEquals, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  deserializeKeyConfig,
  OhttpError,
  serializeKeyConfig,
} from "../mod.ts";
import type { OhttpKeyConfig } from "../mod.ts";

describe("KeyConfig", () => {
  describe("serialize / deserialize roundtrip", () => {
    it("should roundtrip a single config with X25519", () => {
      const config: OhttpKeyConfig = {
        keyId: 0x01,
        kem: 0x0020, // DHKEM(X25519, HKDF-SHA256)
        publicKey: new Uint8Array(32).fill(0xab),
        cipherSuites: [
          { kdf: 0x0001, aead: 0x0001 }, // HKDF-SHA256, AES-128-GCM
        ],
      };

      const serialized = serializeKeyConfig(config);
      const deserialized = deserializeKeyConfig(serialized);

      assertEquals(deserialized.length, 1);
      assertEquals(deserialized[0].keyId, config.keyId);
      assertEquals(deserialized[0].kem, config.kem);
      assertEquals(deserialized[0].publicKey, config.publicKey);
      assertEquals(deserialized[0].cipherSuites, config.cipherSuites);
    });

    it("should roundtrip a config with multiple cipher suites", () => {
      const config: OhttpKeyConfig = {
        keyId: 0xff,
        kem: 0x0020,
        publicKey: new Uint8Array(32).fill(0xcd),
        cipherSuites: [
          { kdf: 0x0001, aead: 0x0001 },
          { kdf: 0x0001, aead: 0x0002 },
        ],
      };

      const serialized = serializeKeyConfig(config);
      const deserialized = deserializeKeyConfig(serialized);

      assertEquals(deserialized.length, 1);
      assertEquals(deserialized[0].cipherSuites.length, 2);
      assertEquals(deserialized[0].cipherSuites[1].aead, 0x0002);
    });

    it("should roundtrip a P-256 config", () => {
      const config: OhttpKeyConfig = {
        keyId: 0x02,
        kem: 0x0010, // DHKEM(P-256, HKDF-SHA256)
        publicKey: new Uint8Array(65).fill(0x04),
        cipherSuites: [
          { kdf: 0x0001, aead: 0x0001 },
        ],
      };

      const serialized = serializeKeyConfig(config);
      const deserialized = deserializeKeyConfig(serialized);

      assertEquals(deserialized.length, 1);
      assertEquals(deserialized[0].kem, 0x0010);
      assertEquals(deserialized[0].publicKey.length, 65);
    });

    it("should deserialize concatenated configs", () => {
      const config1: OhttpKeyConfig = {
        keyId: 0x01,
        kem: 0x0020,
        publicKey: new Uint8Array(32).fill(0xaa),
        cipherSuites: [{ kdf: 0x0001, aead: 0x0001 }],
      };
      const config2: OhttpKeyConfig = {
        keyId: 0x02,
        kem: 0x0020,
        publicKey: new Uint8Array(32).fill(0xbb),
        cipherSuites: [{ kdf: 0x0001, aead: 0x0002 }],
      };

      const s1 = serializeKeyConfig(config1);
      const s2 = serializeKeyConfig(config2);
      const combined = new Uint8Array(s1.length + s2.length);
      combined.set(s1, 0);
      combined.set(s2, s1.length);

      const deserialized = deserializeKeyConfig(combined);
      assertEquals(deserialized.length, 2);
      assertEquals(deserialized[0].keyId, 0x01);
      assertEquals(deserialized[1].keyId, 0x02);
    });
  });

  describe("KEMs", () => {
    const x25519: OhttpKeyConfig = {
      keyId: 0x01,
      kem: 0x0020,
      publicKey: new Uint8Array(32).fill(0xaa),
      cipherSuites: [{ kdf: 0x0001, aead: 0x0003 }],
    };
    const concatAll = (...parts: Uint8Array[]): Uint8Array => {
      const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
      let offset = 0;
      for (const p of parts) {
        out.set(p, offset);
        offset += p.length;
      }
      return out;
    };

    it("should roundtrip post-quantum and hybrid KEM configs", () => {
      for (
        const [kem, npk] of [
          [0x0030, 1216], // X25519Kyber768Draft00
          [0x0040, 800], // ML-KEM-512
          [0x0041, 1184], // ML-KEM-768
          [0x0042, 1568], // ML-KEM-1024
          [0x647a, 1216], // X-Wing
        ]
      ) {
        const config: OhttpKeyConfig = {
          keyId: 0x07,
          kem,
          publicKey: crypto.getRandomValues(new Uint8Array(npk)),
          cipherSuites: [{ kdf: 0x0001, aead: 0x0002 }],
        };
        assertEquals(deserializeKeyConfig(serializeKeyConfig(config)), [
          config,
        ]);
      }
    });

    it("should skip entries with an unknown KEM", () => {
      const unknown: OhttpKeyConfig = {
        keyId: 0x02,
        kem: 0xfffe,
        publicKey: new Uint8Array(77).fill(0xbb),
        cipherSuites: [{ kdf: 0x0001, aead: 0x0003 }],
      };
      const u = serializeKeyConfig(unknown);
      const x = serializeKeyConfig(x25519);

      assertEquals(deserializeKeyConfig(concatAll(u, x)), [x25519]);
      assertEquals(deserializeKeyConfig(concatAll(x, u)), [x25519]);
      assertEquals(deserializeKeyConfig(concatAll(u, x, u)), [x25519]);
      assertEquals(deserializeKeyConfig(u), []);
    });

    it("should parse an unknown KEM when its public key size is given", () => {
      const custom: OhttpKeyConfig = {
        keyId: 0x02,
        kem: 0xfffe,
        publicKey: new Uint8Array(77).fill(0xbb),
        cipherSuites: [{ kdf: 0x0001, aead: 0x0003 }],
      };
      const data = concatAll(
        serializeKeyConfig(custom),
        serializeKeyConfig(x25519),
      );
      assertEquals(
        deserializeKeyConfig(data, [{ id: 0xfffe, publicKeySize: 77 }]),
        [custom, x25519],
      );
    });

    it("should prefer a given public key size over the built-in one", () => {
      const config: OhttpKeyConfig = {
        keyId: 0x03,
        kem: 0x0010,
        publicKey: new Uint8Array(33).fill(0x02), // compressed P-256 point
        cipherSuites: [{ kdf: 0x0001, aead: 0x0001 }],
      };
      const data = serializeKeyConfig(config);
      assertEquals(
        deserializeKeyConfig(data, [{ id: 0x0010, publicKeySize: 33 }]),
        [config],
      );
      assertThrows(() => deserializeKeyConfig(data), Error, "Truncated");
    });

    it("should still throw on a truncated list after a skipped entry", () => {
      const u = serializeKeyConfig({ ...x25519, kem: 0xfffe });
      assertThrows(
        () => deserializeKeyConfig(concatAll(u, new Uint8Array([0x00]))),
        Error,
        "Truncated",
      );
      assertThrows(
        () => deserializeKeyConfig(u.slice(0, u.length - 1)),
        Error,
        "Truncated",
      );
    });
  });

  describe("deserialize errors", () => {
    it("should throw on truncated data", () => {
      assertThrows(
        () => deserializeKeyConfig(new Uint8Array([0x00])),
        Error,
        "Truncated",
      );
    });

    it("should throw on invalid cipher suite length", () => {
      // Build a config where csLen is not a multiple of 4
      const buf = new Uint8Array(2 + 1 + 2 + 32 + 2);
      const view = new DataView(buf.buffer);
      view.setUint16(0, 1 + 2 + 32 + 2); // configLen
      buf[2] = 0x01; // keyId
      view.setUint16(3, 0x0020); // kem
      // publicKey: 32 zero bytes
      view.setUint16(2 + 1 + 2 + 32, 3); // csLen = 3 (not multiple of 4)
      assertThrows(
        () => deserializeKeyConfig(buf),
        Error,
        "multiple of 4",
      );
    });

    const valid: OhttpKeyConfig = {
      keyId: 0x01,
      kem: 0x0020,
      publicKey: new Uint8Array(32).fill(0xaa),
      cipherSuites: [{ kdf: 0x0001, aead: 0x0001 }],
    };

    it("should throw on an empty cipher suite list", () => {
      const empty = serializeKeyConfig({ ...valid, cipherSuites: [] });
      assertThrows(
        () => deserializeKeyConfig(empty),
        OhttpError,
        "must not be empty",
      );
    });

    it("should throw on trailing bytes in an entry", () => {
      const ok = serializeKeyConfig(valid);
      for (const extra of [1, 4]) {
        const buf = new Uint8Array(ok.length + extra);
        buf.set(ok);
        // Extend the entry's length prefix over the extra bytes.
        new DataView(buf.buffer).setUint16(0, ok.length - 2 + extra);
        assertThrows(
          () => deserializeKeyConfig(buf),
          OhttpError,
          "Trailing bytes",
        );
      }
    });

    it("should reject the whole list when a later entry is invalid", () => {
      const ok = serializeKeyConfig(valid);
      const bad = serializeKeyConfig({ ...valid, keyId: 2, cipherSuites: [] });
      const buf = new Uint8Array(ok.length + bad.length);
      buf.set(ok);
      buf.set(bad, ok.length);
      assertThrows(
        () => deserializeKeyConfig(buf),
        OhttpError,
        "must not be empty",
      );
    });
  });
});
