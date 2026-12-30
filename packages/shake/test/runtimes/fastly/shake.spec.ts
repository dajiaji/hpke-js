import { describe, expect, it } from "vitest";

const origin = process.env.FASTLY_TEST_ORIGIN ?? "http://127.0.0.1:7676";

const KDFS = ["0x0010", "0x0011", "0x0012", "0x0013"];

// Fastly Compute does not support the key generation of the KEMs of
// @hpke/core. Only this error is expected: another one (e.g., an invalid KDF)
// must fail the test.
async function expectUnsupportedRuntime(
  kem: string,
  kdf: string,
) {
  const res = await fetch(
    `${origin}/test?kem=${kem}&kdf=${kdf}`,
  );
  expect(res.status).toBe(200);
  expect(await res.text()).toMatch(/^ng: .*generateKey is not a function/);
}

async function derive(kdf: string, len: number): Promise<string> {
  const res = await fetch(`${origin}/derive?kdf=${kdf}&len=${len}`);
  expect(res.status).toBe(200);
  return await res.text();
}

describe("Fastly Compute", () => {
  describe("GET /test?kem=0x0010", () => {
    it("should return ng", async () => {
      for (const kdf of KDFS) {
        await expectUnsupportedRuntime("0x0010", kdf);
      }
    });
  });

  describe("GET /test?kem=0x0011", () => {
    it("should return ng", async () => {
      for (const kdf of KDFS) {
        await expectUnsupportedRuntime("0x0011", kdf);
      }
    });
  });

  describe("GET /test?kem=0x0012", () => {
    it("should return ng", async () => {
      for (const kdf of KDFS) {
        await expectUnsupportedRuntime("0x0012", kdf);
      }
    });
  });

  // The KDFs themselves work on Fastly Compute: the outputs for the empty
  // input are those of FIPS 202 and RFC 9861.
  describe("GET /derive", () => {
    it("should conform to SHAKE128 of FIPS 202", async () => {
      expect(await derive("0x0010", 32)).toBe(
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
      );
    });

    it("should conform to SHAKE256 of FIPS 202", async () => {
      expect(await derive("0x0011", 32)).toBe(
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
      );
    });

    it("should conform to TurboSHAKE128 of RFC 9861", async () => {
      expect(await derive("0x0012", 32)).toBe(
        "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c",
      );
    });

    it("should conform to TurboSHAKE256 of RFC 9861", async () => {
      expect(await derive("0x0013", 64)).toBe(
        "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db" +
          "11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0",
      );
    });

    it("should return ng for an invalid KDF", async () => {
      expect(await derive("0xffff", 32)).toMatch(/^ng: .*invalid kdf$/);
    });
  });
});
