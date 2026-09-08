import { getKms, type KmsProvider } from "./kms";
import {
  decryptFromString,
  encryptToString,
  type SymmetricCiphertext,
} from "./symmetric";

/**
 * Envelope encryption, for large payloads: medical records, attachments,
 * anything that will not fit a KMS request.
 *
 * Each record gets its own random data key (DEK). The record is encrypted
 * under the DEK; the DEK is wrapped by the KMS and stored beside it. The
 * master key never touches record content.
 *
 * Why not just encrypt everything under one master key?
 *
 *   - **Blast radius.** A leaked DEK exposes exactly one record.
 *   - **Rotation is cheap.** Rotating the master key means re-wrapping DEKs —
 *     kilobytes — instead of decrypting and re-encrypting every record.
 *   - **The master key stays in the KMS.** Only small wrap/unwrap calls cross
 *     the boundary, so an HSM that never exports key material still works.
 *   - **GCM nonce hygiene.** A 96-bit random IV starts to risk collision after
 *     ~2^32 messages under one key. Per-record keys mean each key encrypts
 *     essentially one message, so the birthday bound is unreachable.
 *
 * Small secrets — the TOTP seed, say — skip all of this and use
 * `kms.wrap`/`unwrap` directly: a second layer buys nothing for 32 bytes.
 */

/** Exactly what a caller should persist. Contains no usable key material. */
export interface EncryptedRecord {
  version: "v1";
  /** The DEK, wrapped under the KMS master key. */
  wrappedDek: string;
  /** The payload, encrypted under the DEK: `v1.<iv>.<tag>.<ct>`. */
  payload: string;
}

export interface EncryptOptions {
  /**
   * Additional authenticated data. Not encrypted, but bound to the ciphertext:
   * pass a record id and a valid payload can no longer be transplanted onto a
   * different record. The identical value must be supplied to decrypt.
   */
  aad?: Buffer | string;
  kms?: KmsProvider;
}

function toBuffer(value: Buffer | string | undefined): Buffer | undefined {
  if (value === undefined) return undefined;
  return typeof value === "string" ? Buffer.from(value, "utf8") : value;
}

/**
 * Encrypts a payload under a fresh per-record DEK.
 *
 * The DEK is generated, used, and dropped within this function — it is never
 * returned, logged, or exposed on the result type.
 */
export async function encryptRecord(
  plaintext: Buffer | string,
  options: EncryptOptions = {},
): Promise<EncryptedRecord> {
  const kms = options.kms ?? getKms();
  const dek = await kms.generateDataKey();

  try {
    return {
      version: "v1",
      wrappedDek: dek.wrapped,
      payload: encryptToString(dek.plaintext, plaintext, toBuffer(options.aad)),
    };
  } finally {
    // Best-effort hygiene: shorten the window in which the DEK sits in a heap
    // page that could reach a core dump or swap. Not a guarantee — V8 may have
    // copied the buffer — but it costs nothing.
    dek.plaintext.fill(0);
  }
}

/**
 * Reverses `encryptRecord`. Throws `DecryptionError` if the wrapped DEK, the
 * payload or the AAD has been tampered with.
 */
export async function decryptRecord(
  record: EncryptedRecord,
  options: EncryptOptions = {},
): Promise<Buffer> {
  const kms = options.kms ?? getKms();
  const dek = await kms.unwrap(record.wrappedDek);

  try {
    return decryptFromString(dek, record.payload, toBuffer(options.aad));
  } finally {
    dek.fill(0);
  }
}

/** Convenience for JSON payloads, which is what most records are. */
export async function encryptJson(
  value: unknown,
  options: EncryptOptions = {},
): Promise<EncryptedRecord> {
  return encryptRecord(JSON.stringify(value), options);
}

export async function decryptJson<T = unknown>(
  record: EncryptedRecord,
  options: EncryptOptions = {},
): Promise<T> {
  return JSON.parse((await decryptRecord(record, options)).toString("utf8")) as T;
}

/**
 * Re-wraps a record's DEK under the KMS's current master key without touching
 * the payload. This is what makes master-key rotation cheap: the record itself,
 * however large, is never re-encrypted.
 */
export async function rewrapRecord(
  record: EncryptedRecord,
  options: { kms?: KmsProvider } = {},
): Promise<EncryptedRecord> {
  const kms = options.kms ?? getKms();
  const dek = await kms.unwrap(record.wrappedDek);

  try {
    return { ...record, wrappedDek: await kms.wrap(dek) };
  } finally {
    dek.fill(0);
  }
}

export type { SymmetricCiphertext };
