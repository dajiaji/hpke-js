import type {
  AeadEncryptionContext,
  AeadId,
  AeadInterface,
} from "@hpke/common";

import { NativeAeadContext } from "./nativeAead.ts";

export class AesGcmContext extends NativeAeadContext {
  public constructor(key: ArrayBufferLike | ArrayBufferView) {
    super(key, "AES-GCM", "raw");
  }
}

/**
 * The AES-128-GCM for HPKE AEAD implementing {@link AeadInterface}.
 *
 * When using `@hpke/core`, the instance of this class must be specified
 * to the `aead` parameter of {@link CipherSuiteParams} instead of `AeadId.Aes128Gcm`.
 *
 * @example
 *
 * ```ts
 * import {
 *   Aes128Gcm,
 *   CipherSuite,
 *   DhkemP256HkdfSha256,
 *   HkdfSha256,
 * } from "@hpke/core";
 *
 * const suite = new CipherSuite({
 *   kem: new DhkemP256HkdfSha256(),
 *   kdf: new HkdfSha256(),
 *   aead: new Aes128Gcm(),
 * });
 * ```
 */
export class Aes128Gcm implements AeadInterface {
  /** AeadId.Aes128Gcm (0x0001) */
  public readonly id: AeadId = 0x0001; // AeadId.Aes128Gcm
  /** 16 */
  public readonly keySize: number = 16;
  /** 12 */
  public readonly nonceSize: number = 12;
  /** 16 */
  public readonly tagSize: number = 16;

  public createEncryptionContext(
    key: ArrayBufferLike | ArrayBufferView,
  ): AeadEncryptionContext {
    return new AesGcmContext(key);
  }
}

/**
 * The AES-256-GCM for HPKE AEAD implementing {@link AeadInterface}.
 *
 * When using `@hpke/core`, the instance of this class must be specified
 * to the `aead` parameter of {@link CipherSuiteParams} instead of `AeadId.Aes256Gcm`
 * as follows:
 *
 * @example
 *
 * ```ts
 * import {
 *   Aes256Gcm,
 *   CipherSuite,
 *   DhkemP256HkdfSha256,
 *   HkdfSha256,
 * } from "@hpke/core";
 *
 * const suite = new CipherSuite({
 *   kem: new DhkemP256HkdfSha256(),
 *   kdf: new HkdfSha256(),
 *   aead: new Aes256Gcm(),
 * });
 * ```
 */
export class Aes256Gcm extends Aes128Gcm {
  /** AeadId.Aes256Gcm (0x0002) */
  override id: AeadId = 0x0002; // AeadId.Aes256Gcm
  /** 32 */
  override keySize: number = 32;
  /** 12 */
  override nonceSize: number = 12;
  /** 16 */
  override tagSize: number = 16;
}
