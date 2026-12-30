import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("Cloudflare Workers", () => {
  describe("GET /test", () => {
    it("should return ok", async () => {
      for (const kem of ["0x0010", "0x0011", "0x0012"]) {
        for (const kdf of ["0x0010", "0x0011", "0x0012", "0x0013"]) {
          const res = await SELF.fetch(
            `https://example.com/test?kem=${kem}&kdf=${kdf}`,
          );
          expect(res.status).toBe(200);
          expect(await res.text()).toBe("ok");
        }
      }
    });
  });
});
