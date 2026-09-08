import { verify as nodeVerify } from "node:crypto";

import { hashObject } from "./hash";
import { getKms, publicKeyFromPem, type KeyRef, type KmsProvider } from "./kms";

/**
 * Ed25519 signatures: the authenticity half of tamper-evidence.
 *
 * A hash proves a record has not changed *if* you already hold a trustworthy
 * copy of the hash. A signature proves who vouched for it — an attacker who
 * rewrites a record can recompute its hash, but cannot forge the signature
 * without the private key, which lives inside the KMS.
 *
 * Ed25519 over ECDSA: deterministic (no nonce to leak a key through), small
 * keys and signatures, no curve parameters to get wrong, and native in
 * `node:crypto` since Node 12 — no third-party primitive needed.
 */

export const SIGNATURE_BYTES = 64;

export interface Signature {
  /** Which key signed it, so a verifier knows what to fetch. */
  keyRef: KeyRef;
  algorithm: "ed25519";
  /** Base64 signature bytes. */
  value: string;
  signedAt: string;
}

/**
 * Signs a digest with the referenced KMS key.
 *
 * We sign the *hash* rather than the record, so the payload never has to cross
 * the KMS boundary — the same shape an HSM or AWS KMS Sign call requires.
 * (Ed25519 hashes internally too; that is independent of this choice.)
 */
export async function sign(
  keyRef: KeyRef,
  hash: Buffer,
  options: { kms?: KmsProvider } = {},
): Promise<Signature> {
  const kms = options.kms ?? getKms();
  const value = await kms.sign(keyRef, hash);

  return {
    keyRef,
    algorithm: "ed25519",
    value: value.toString("base64"),
    signedAt: new Date().toISOString(),
  };
}

/**
 * Verifies a signature against an SPKI PEM public key.
 *
 * Needs no KMS access and no secrets, so anyone holding the public key — an
 * auditor, a downstream service, a patient's own client — can check a record
 * independently. Returns false rather than throwing on malformed input, so a
 * corrupt signature and a wrong one are handled identically.
 */
export function verify(
  publicKeyPem: string,
  hash: Buffer,
  signature: Signature | Buffer | string,
): boolean {
  try {
    const bytes = toSignatureBytes(signature);
    if (bytes.length !== SIGNATURE_BYTES) {
      return false;
    }

    return nodeVerify(null, hash, publicKeyFromPem(publicKeyPem), bytes);
  } catch {
    return false;
  }
}

function toSignatureBytes(signature: Signature | Buffer | string): Buffer {
  if (Buffer.isBuffer(signature)) return signature;
  if (typeof signature === "string") return Buffer.from(signature, "base64");
  return Buffer.from(signature.value, "base64");
}

/** Canonicalise, hash, sign — the whole tamper-evidence path for a record. */
export async function signObject(
  keyRef: KeyRef,
  value: unknown,
  options: { kms?: KmsProvider } = {},
): Promise<Signature> {
  return sign(keyRef, hashObject(value), options);
}

/**
 * Re-derives the hash from the object and checks the signature against it.
 *
 * This is the operation that actually detects tampering: any change to the
 * record produces a different canonical form, a different hash, and a
 * signature that no longer verifies.
 */
export function verifyObject(
  publicKeyPem: string,
  value: unknown,
  signature: Signature | Buffer | string,
): boolean {
  try {
    return verify(publicKeyPem, hashObject(value), signature);
  } catch {
    // canonicalize() rejects some inputs outright; that is a failed
    // verification, not a crash.
    return false;
  }
}
