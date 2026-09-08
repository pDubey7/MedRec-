import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

/**
 * AES-256-GCM: the one symmetric primitive in this codebase.
 *
 * GCM is an AEAD mode, so a single operation gives us both confidentiality
 * (the plaintext is hidden) and integrity (any modification is detected on
 * decrypt). Every other module here — KMS wrapping, envelope encryption —
 * is built on these two functions rather than calling `node:crypto` directly,
 * so there is exactly one place where cipher parameters are chosen.
 *
 * This module is Node-only. The Edge middleware must never import it.
 */

export const KEY_BYTES = 32; // AES-256
export const IV_BYTES = 12; // 96-bit nonce, the size GCM is specified for.
export const AUTH_TAG_BYTES = 16;

/** Wire-format version, so the scheme can be rotated without ambiguity. */
export const SERIALIZED_VERSION = "v1";

export interface SymmetricCiphertext {
  ciphertext: Buffer;
  iv: Buffer;
  authTag: Buffer;
}

export class DecryptionError extends Error {
  constructor(message = "Decryption failed") {
    super(message);
    this.name = "DecryptionError";
  }
}

/** A fresh 256-bit key from the system CSPRNG. */
export function generateKey(): Buffer {
  return randomBytes(KEY_BYTES);
}

function assertKey(key: Buffer): void {
  if (key.length !== KEY_BYTES) {
    throw new Error(
      `AES-256-GCM requires a ${KEY_BYTES}-byte key, got ${key.length}`,
    );
  }
}

/**
 * Encrypts under `key`, generating a fresh random IV every call.
 *
 * A GCM nonce must never repeat under the same key: two messages sharing an
 * IV leak the XOR of their plaintexts and, worse, allow forgery. The IV is
 * therefore never a caller-supplied parameter.
 *
 * `aad` is authenticated but not encrypted — use it to bind a ciphertext to
 * its context (a record id, say), so a valid blob cannot be moved somewhere
 * it does not belong.
 */
export function encrypt(
  key: Buffer,
  plaintext: Buffer | string,
  aad?: Buffer,
): SymmetricCiphertext {
  assertKey(key);

  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  if (aad) {
    cipher.setAAD(aad);
  }

  const ciphertext = Buffer.concat([
    cipher.update(
      typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : plaintext,
    ),
    cipher.final(),
  ]);

  return { ciphertext, iv, authTag: cipher.getAuthTag() };
}

/**
 * Reverses `encrypt`, throwing `DecryptionError` if the GCM tag does not
 * verify.
 *
 * A wrong key, a flipped bit in the ciphertext, a forged tag and mismatched
 * AAD all fail identically and with the same message. That is deliberate:
 * distinguishing them would hand an attacker an oracle.
 */
export function decrypt(
  key: Buffer,
  parts: SymmetricCiphertext,
  aad?: Buffer,
): Buffer {
  assertKey(key);

  if (parts.iv.length !== IV_BYTES || parts.authTag.length !== AUTH_TAG_BYTES) {
    throw new DecryptionError();
  }

  try {
    const decipher = createDecipheriv("aes-256-gcm", key, parts.iv);
    decipher.setAuthTag(parts.authTag);
    if (aad) {
      decipher.setAAD(aad);
    }

    return Buffer.concat([decipher.update(parts.ciphertext), decipher.final()]);
  } catch {
    throw new DecryptionError();
  }
}

/**
 * Renders a ciphertext as `v1.<iv>.<authTag>.<ciphertext>`, all base64.
 *
 * This is the exact format already stored in `User.mfaSecret`, preserved so
 * that secrets enrolled before this library existed keep decrypting.
 */
export function serialize(parts: SymmetricCiphertext): string {
  return [
    SERIALIZED_VERSION,
    parts.iv.toString("base64"),
    parts.authTag.toString("base64"),
    parts.ciphertext.toString("base64"),
  ].join(".");
}

/** Parses the `serialize` format. Throws `DecryptionError` on anything else. */
export function deserialize(serialized: string): SymmetricCiphertext {
  const segments = serialized.split(".");
  const [version, ivB64, authTagB64, ciphertextB64] = segments;

  if (
    segments.length !== 4 ||
    ivB64 === undefined ||
    authTagB64 === undefined ||
    ciphertextB64 === undefined
  ) {
    throw new DecryptionError("Malformed ciphertext");
  }

  if (version !== SERIALIZED_VERSION) {
    throw new DecryptionError(`Unsupported ciphertext version: ${version}`);
  }

  const iv = Buffer.from(ivB64, "base64");
  const authTag = Buffer.from(authTagB64, "base64");

  if (iv.length !== IV_BYTES || authTag.length !== AUTH_TAG_BYTES) {
    throw new DecryptionError("Malformed ciphertext");
  }

  return { iv, authTag, ciphertext: Buffer.from(ciphertextB64, "base64") };
}

/** `encrypt` + `serialize`, the combination almost every caller wants. */
export function encryptToString(
  key: Buffer,
  plaintext: Buffer | string,
  aad?: Buffer,
): string {
  return serialize(encrypt(key, plaintext, aad));
}

/** `deserialize` + `decrypt`. */
export function decryptFromString(
  key: Buffer,
  serialized: string,
  aad?: Buffer,
): Buffer {
  return decrypt(key, deserialize(serialized), aad);
}
