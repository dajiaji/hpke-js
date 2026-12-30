import { OhttpError } from "./errors.ts";

/** A KDF/AEAD pair advertised in a KeyConfig. */
export interface OhttpCipherSuite {
  /** KDF identifier. */
  kdf: number;
  /** AEAD identifier. */
  aead: number;
}

/** Parsed public key configuration for OHTTP (RFC 9458 Section 3). */
export interface OhttpKeyConfig {
  /** Key identifier (0–255). */
  keyId: number;
  /** HPKE KEM identifier. */
  kem: number;
  /** Serialized public key for the KEM. */
  publicKey: Uint8Array;
  /** KDF/AEAD pairs supported by this key. */
  cipherSuites: OhttpCipherSuite[];
}

/**
 * The identifier and public key length of a KEM, as needed to parse its
 * KeyConfig entries. Every `KemInterface` instance satisfies this.
 */
export interface OhttpKemPublicKeySize {
  /** HPKE KEM identifier. */
  readonly id: number;
  /** Length of the serialized public key (Npk) in bytes. */
  readonly publicKeySize: number;
}

/**
 * Deserialize an `application/ohttp-keys` payload into key configurations.
 *
 * The wire format is a sequence of length-prefixed KeyConfig entries:
 *
 *   KeyConfig {
 *     Key Identifier (8),
 *     KEM ID (16),
 *     Public Key (Npk bytes, determined by KEM),
 *     Cipher Suites Length (16),
 *     Cipher Suites (variable) {
 *       KDF ID (16),
 *       AEAD ID (16),
 *     } ...
 *   }
 *
 * Each KeyConfig is prefixed with its 2-byte length.
 *
 * An incorrectly encoded payload is rejected as a whole (RFC 9458 Section
 * 3.2): a truncated entry, an empty cipher suite list, or bytes left over
 * after an entry's cipher suites all throw an `OhttpError`.
 *
 * The public key length is not on the wire; it follows from the KEM. An entry
 * whose KEM is neither built in (see below) nor listed in `kems` cannot be
 * parsed, so it is skipped by its length prefix and left out of the result.
 * A gateway can therefore add keys for a new KEM without breaking clients
 * that do not use it.
 *
 * Built-in KEMs: DHKEM(P-256/P-384/P-521), DHKEM(X25519), DHKEM(X448),
 * X25519Kyber768Draft00, ML-KEM-512/768/1024 and X-Wing.
 *
 * @param data The `application/ohttp-keys` payload.
 * @param kems Additional KEMs to parse, e.g. the `KemInterface` instances the
 *   application uses. Their `publicKeySize` takes precedence over the built-in
 *   one for the same `id`.
 */
export function deserializeKeyConfig(
  data: Uint8Array,
  kems: readonly OhttpKemPublicKeySize[] = [],
): OhttpKeyConfig[] {
  const configs: OhttpKeyConfig[] = [];
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let offset = 0;

  while (offset < data.byteLength) {
    if (offset + 2 > data.byteLength) {
      throw new OhttpError("Truncated key configuration length prefix");
    }
    const configLen = view.getUint16(offset);
    offset += 2;

    if (offset + configLen > data.byteLength) {
      throw new OhttpError("Truncated key configuration entry");
    }

    const configEnd = offset + configLen;
    const config = parseSingleKeyConfig(data, view, offset, configEnd, kems);
    if (config) configs.push(config);
    offset = configEnd;
  }

  return configs;
}

function parseSingleKeyConfig(
  data: Uint8Array,
  view: DataView,
  start: number,
  end: number,
  kems: readonly OhttpKemPublicKeySize[],
): OhttpKeyConfig | undefined {
  let offset = start;

  if (offset + 1 > end) throw new OhttpError("Truncated key config: keyId");
  const keyId = data[offset];
  offset += 1;

  if (offset + 2 > end) throw new OhttpError("Truncated key config: kem");
  const kem = view.getUint16(offset);
  offset += 2;

  const npk = kems.find((k) => k.id === kem)?.publicKeySize ??
    kemPublicKeyLength(kem);
  // Unknown KEM: the entry's layout is unknown, so the caller skips it.
  if (npk === undefined) return undefined;

  if (offset + npk > end) {
    throw new OhttpError("Truncated key config: publicKey");
  }
  const publicKey = data.slice(offset, offset + npk);
  offset += npk;

  if (offset + 2 > end) {
    throw new OhttpError("Truncated key config: cipherSuites length");
  }
  const csLen = view.getUint16(offset);
  offset += 2;

  if (csLen % 4 !== 0) {
    throw new OhttpError(
      "Invalid cipher suites length (must be multiple of 4)",
    );
  }
  if (csLen === 0) {
    throw new OhttpError("Invalid cipher suites length (must not be empty)");
  }
  if (offset + csLen > end) {
    throw new OhttpError("Truncated key config: cipherSuites");
  }
  if (offset + csLen < end) {
    throw new OhttpError("Trailing bytes in key config");
  }

  const cipherSuites: OhttpCipherSuite[] = [];
  const csEnd = offset + csLen;
  while (offset < csEnd) {
    const kdf = view.getUint16(offset);
    offset += 2;
    const aead = view.getUint16(offset);
    offset += 2;
    cipherSuites.push({ kdf, aead });
  }

  return { keyId, kem, publicKey, cipherSuites };
}

/**
 * Serialize a single key configuration to `application/ohttp-keys` format.
 * The result is a length-prefixed KeyConfig entry.
 */
export function serializeKeyConfig(config: OhttpKeyConfig): Uint8Array {
  validateKeyId(config.keyId);
  const npk = config.publicKey.byteLength;
  const csLen = config.cipherSuites.length * 4;
  // keyId(1) + kem(2) + publicKey(npk) + csLen(2) + cipherSuites(csLen)
  const configLen = 1 + 2 + npk + 2 + csLen;
  // 2-byte length prefix + config body
  const buf = new Uint8Array(2 + configLen);
  const view = new DataView(buf.buffer);
  let offset = 0;

  view.setUint16(offset, configLen);
  offset += 2;

  buf[offset] = config.keyId;
  offset += 1;

  view.setUint16(offset, config.kem);
  offset += 2;

  buf.set(config.publicKey, offset);
  offset += npk;

  view.setUint16(offset, csLen);
  offset += 2;

  for (const cs of config.cipherSuites) {
    view.setUint16(offset, cs.kdf);
    offset += 2;
    view.setUint16(offset, cs.aead);
    offset += 2;
  }

  return buf;
}

/** Return the public key length in bytes for a KEM ID, if it is built in. */
function kemPublicKeyLength(kemId: number): number | undefined {
  switch (kemId) {
    case 0x0010: // DHKEM(P-256, HKDF-SHA256)
      return 65;
    case 0x0011: // DHKEM(P-384, HKDF-SHA384)
      return 97;
    case 0x0012: // DHKEM(P-521, HKDF-SHA512)
      return 133;
    case 0x0020: // DHKEM(X25519, HKDF-SHA256)
      return 32;
    case 0x0021: // DHKEM(X448, HKDF-SHA512)
      return 56;
    case 0x0030: // X25519Kyber768Draft00
    case 0x647a: // X-Wing
      return 1216;
    case 0x0040: // ML-KEM-512
      return 800;
    case 0x0041: // ML-KEM-768
      return 1184;
    case 0x0042: // ML-KEM-1024
      return 1568;
    default:
      return undefined;
  }
}

/** Validate the one-octet key identifier without coercion or truncation. */
export function validateKeyId(keyId: number): void {
  if (!Number.isInteger(keyId) || keyId < 0 || keyId > 255) {
    throw new OhttpError("keyId must be an integer between 0 and 255");
  }
}
