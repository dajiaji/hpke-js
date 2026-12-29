import type {
  AeadEncryptionContext,
  AeadId,
  AeadInterface,
} from "@hpke/common";
import { NotSupportedError } from "@hpke/common";

import { NativeAeadContext } from "./nativeAead.ts";

export class Chacha20Poly1305Context extends NativeAeadContext {
  public constructor(key: ArrayBufferLike | ArrayBufferView) {
    // ChaCha20-Poly1305 keys are imported as "raw-secret"; "raw" is rejected.
    super(key, "ChaCha20-Poly1305", "raw-secret");
  }

  protected override async _importKey(key: ArrayBuffer): Promise<CryptoKey> {
    try {
      return await super._importKey(key);
    } catch (e: unknown) {
      // The runtimes without ChaCha20-Poly1305 reject the "raw-secret" format
      // with TypeError or the algorithm name with NotSupportedError. The key
      // is a private copy, so a TypeError is not caused by the given buffer.
      if (
        !(e instanceof TypeError || (e as Error)?.name === "NotSupportedError")
      ) {
        throw e;
      }
      throw new NotSupportedError(
        "ChaCha20-Poly1305 is not supported by the Web Cryptography API of this runtime",
      );
    }
  }
}

/**
 * The ChaCha20Poly1305 for HPKE AEAD implementing {@link AeadInterface}.
 *
 * This class relies on the ChaCha20-Poly1305 of the Web Cryptography API
 * ({@link https://wicg.github.io/webcrypto-modern-algos/ | Modern Algorithms in the Web Cryptography API}),
 * which is not available on every runtime yet. Where it is unavailable,
 * sealing and opening fail with an error whose message says so. Use
 * {@link https://jsr.io/@hpke/chacha20poly1305 | @hpke/chacha20poly1305},
 * a pure TypeScript implementation, to support such runtimes.
 *
 * The instance of this class can be specified to the `aead` parameter of
 * {@link CipherSuiteParams} as follows:
 *
 * @example
 *
 * ```ts
 * import {
 *   Chacha20Poly1305,
 *   CipherSuite,
 *   DhkemX25519HkdfSha256,
 *   HkdfSha256,
 * } from "@hpke/core";
 *
 * const suite = new CipherSuite({
 *   kem: new DhkemX25519HkdfSha256(),
 *   kdf: new HkdfSha256(),
 *   aead: new Chacha20Poly1305(),
 * });
 * ```
 */
export class Chacha20Poly1305 implements AeadInterface {
  /** AeadId.Chacha20Poly1305 (0x0003) */
  public readonly id: AeadId = 0x0003; // AeadId.Chacha20Poly1305
  /** 32 */
  public readonly keySize: number = 32;
  /** 12 */
  public readonly nonceSize: number = 12;
  /** 16 */
  public readonly tagSize: number = 16;

  public createEncryptionContext(
    key: ArrayBufferLike | ArrayBufferView,
  ): AeadEncryptionContext {
    return new Chacha20Poly1305Context(key);
  }
}
