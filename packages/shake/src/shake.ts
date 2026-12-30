import type { KdfId } from "@hpke/common";
import { Keccak, OneStageKdf } from "@hpke/common";

/**
 * The base class of the SHAKE and TurboSHAKE KDFs.
 */
class KeccakKdf extends OneStageKdf {
  public readonly id: KdfId = 0x0010; // KdfId.Shake128
  public readonly hashSize: number = 32;
  /** The rate of the sponge in bytes. */
  protected readonly _rate: number = 168;
  /** The number of rounds of the Keccak permutation. */
  protected readonly _rounds: number = 24;

  protected _derive(ikm: Uint8Array, len: number): Uint8Array {
    // Both SHAKE and TurboSHAKE (with D = 0x1f) use the domain separation
    // byte 0x1f.
    return new Keccak(this._rate, 0x1f, len, true, this._rounds)
      .update(ikm)
      .digest();
  }
}

/**
 * The SHAKE128 one-stage KDF (0x0010) for HPKE defined in
 * [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/).
 *
 * The instance of this class can be specified to the
 * {@link https://jsr.io/@hpke/core/doc/~/CipherSuiteParams | CipherSuiteParams} as follows:
 *
 * @example
 *
 * ```ts
 * import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256 } from "@hpke/core";
 * import { Shake128 } from "@hpke/shake";
 *
 * const suite = new CipherSuite({
 *   kem: new DhkemP256HkdfSha256(),
 *   kdf: new Shake128(),
 *   aead: new Aes128Gcm(),
 * });
 * ```
 */
export class Shake128 extends KeccakKdf {
  /** KdfId.Shake128 (0x0010) */
  public override readonly id: KdfId = 0x0010;
  /** 32 */
  public override readonly hashSize: number = 32;
}

/**
 * The SHAKE256 one-stage KDF (0x0011) for HPKE defined in
 * [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/).
 *
 * The instance of this class can be specified to the
 * {@link https://jsr.io/@hpke/core/doc/~/CipherSuiteParams | CipherSuiteParams} as follows:
 *
 * @example
 *
 * ```ts
 * import { Aes256Gcm, CipherSuite, DhkemP384HkdfSha384 } from "@hpke/core";
 * import { Shake256 } from "@hpke/shake";
 *
 * const suite = new CipherSuite({
 *   kem: new DhkemP384HkdfSha384(),
 *   kdf: new Shake256(),
 *   aead: new Aes256Gcm(),
 * });
 * ```
 */
export class Shake256 extends KeccakKdf {
  /** KdfId.Shake256 (0x0011) */
  public override readonly id: KdfId = 0x0011;
  /** 64 */
  public override readonly hashSize: number = 64;
  protected override readonly _rate: number = 136;
}

/**
 * The TurboSHAKE128 one-stage KDF (0x0012) for HPKE defined in
 * [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/).
 *
 * The instance of this class can be specified to the
 * {@link https://jsr.io/@hpke/core/doc/~/CipherSuiteParams | CipherSuiteParams} as follows:
 *
 * @example
 *
 * ```ts
 * import { Aes128Gcm, CipherSuite, DhkemX25519HkdfSha256 } from "@hpke/core";
 * import { TurboShake128 } from "@hpke/shake";
 *
 * const suite = new CipherSuite({
 *   kem: new DhkemX25519HkdfSha256(),
 *   kdf: new TurboShake128(),
 *   aead: new Aes128Gcm(),
 * });
 * ```
 */
export class TurboShake128 extends KeccakKdf {
  /** KdfId.TurboShake128 (0x0012) */
  public override readonly id: KdfId = 0x0012;
  /** 32 */
  public override readonly hashSize: number = 32;
  protected override readonly _rounds: number = 12;
}

/**
 * The TurboSHAKE256 one-stage KDF (0x0013) for HPKE defined in
 * [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/).
 *
 * The instance of this class can be specified to the
 * {@link https://jsr.io/@hpke/core/doc/~/CipherSuiteParams | CipherSuiteParams} as follows:
 *
 * @example
 *
 * ```ts
 * import { Aes256Gcm, CipherSuite, DhkemX448HkdfSha512 } from "@hpke/core";
 * import { TurboShake256 } from "@hpke/shake";
 *
 * const suite = new CipherSuite({
 *   kem: new DhkemX448HkdfSha512(),
 *   kdf: new TurboShake256(),
 *   aead: new Aes256Gcm(),
 * });
 * ```
 */
export class TurboShake256 extends KeccakKdf {
  /** KdfId.TurboShake256 (0x0013) */
  public override readonly id: KdfId = 0x0013;
  /** 64 */
  public override readonly hashSize: number = 64;
  protected override readonly _rate: number = 136;
  protected override readonly _rounds: number = 12;
}
