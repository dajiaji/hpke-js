import type { AeadEncryptionContext } from "@hpke/common";
import { AEAD_USAGES, NativeAlgorithm, toArrayBuffer } from "@hpke/common";

/**
 * An AEAD encryption context backed by the Web Cryptography API.
 *
 * It serves the algorithms taking `AeadParams` (`iv` and `additionalData`),
 * which differ only in the algorithm name and the raw key format.
 */
export class NativeAeadContext extends NativeAlgorithm
  implements AeadEncryptionContext {
  private _rawKey: ArrayBuffer;
  // Shared by the concurrent calls so that the key is imported only once.
  private _key: Promise<CryptoKey> | undefined = undefined;
  private _name: string;
  private _format: string;

  /**
   * @param key A raw key.
   * @param name An algorithm name of the Web Cryptography API.
   * @param format A key format to import the raw key with.
   */
  public constructor(
    key: ArrayBufferLike | ArrayBufferView,
    name: string,
    format: string,
  ) {
    super();
    // Always hold a private copy: it is zeroized after the import, which must
    // not reach the buffer of the caller.
    this._rawKey =
      (ArrayBuffer.isView(key)
        ? new Uint8Array(key.buffer, key.byteOffset, key.byteLength)
        : new Uint8Array(key)).slice().buffer as ArrayBuffer;
    this._name = name;
    this._format = format;
  }

  public async seal(
    iv: ArrayBufferLike | ArrayBufferView,
    data: ArrayBufferLike | ArrayBufferView,
    aad: ArrayBufferLike | ArrayBufferView,
  ): Promise<ArrayBuffer> {
    const key = await this._setupKey();
    const alg = {
      name: this._name,
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
    };
    const ct: ArrayBuffer = await (this._api as SubtleCrypto).encrypt(
      alg,
      key,
      toArrayBuffer(data),
    );
    return ct;
  }

  public async open(
    iv: ArrayBufferLike | ArrayBufferView,
    data: ArrayBufferLike | ArrayBufferView,
    aad: ArrayBufferLike | ArrayBufferView,
  ): Promise<ArrayBuffer> {
    const key = await this._setupKey();
    const alg = {
      name: this._name,
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
    };
    const pt: ArrayBuffer = await (this._api as SubtleCrypto).decrypt(
      alg,
      key,
      toArrayBuffer(data),
    );
    return pt;
  }

  protected _setupKey(): Promise<CryptoKey> {
    if (this._key === undefined) {
      this._key = this._loadKey().catch((e: unknown) => {
        // Let the next call retry with the raw key, which is still intact.
        this._key = undefined;
        throw e;
      });
    }
    return this._key;
  }

  private async _loadKey(): Promise<CryptoKey> {
    await this._setup();
    const key = await this._importKey(this._rawKey);
    (new Uint8Array(this._rawKey)).fill(0);
    return key;
  }

  protected async _importKey(key: ArrayBuffer): Promise<CryptoKey> {
    return await (this._api as SubtleCrypto).importKey(
      // "raw-secret" is not in the KeyFormat of every TypeScript lib yet.
      this._format as "raw",
      key,
      { name: this._name },
      true,
      AEAD_USAGES,
    );
  }
}
