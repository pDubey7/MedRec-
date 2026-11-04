import { canonicalize, sha256, sha256Hex } from "@/lib/crypto";

/**
 * The record's content hash.
 *
 * Two properties matter here:
 *
 *   1. **It is computed over the canonical form.** `canonicalize()` sorts keys
 *      and rejects NaN/Infinity, so the same logical header always produces the
 *      same bytes — a record read back from Postgres, or re-serialised through
 *      JSON, hashes identically. Without that, a record could fail its own
 *      integrity check for no reason.
 *
 *   2. **It covers the hash of the CIPHERTEXT, not the plaintext.** Integrity
 *      can therefore be verified by anyone holding the row — an auditor, a
 *      backup checker — with no ability to decrypt and no KMS access at all.
 *
 * It is NOT signed and NOT what the hash chain links on. Anyone who can write
 * the row can recompute it. Tamper-evidence comes from the record hash in
 * `lib/chain/record-hash.ts`, which is signed by the org key and chained.
 * This hash remains a cheap pre-decryption integrity check in `getRecord`.
 *
 * Field names are snake_case here and nowhere else in the codebase. That is
 * intentional: it is a stable wire format, independent of how TypeScript or
 * Prisma happen to name things.
 */
export interface ContentHashInput {
  recordId: string;
  patientId: string;
  organizationId: string;
  doctorId: string;
  version: number;
  timestamp: Date;
  /** The AES-GCM ciphertext exactly as stored. */
  encryptedPayload: Buffer;
}

/** The canonical header that gets hashed. Exported so tests can inspect it. */
export function contentHashPreimage(
  input: ContentHashInput,
): Record<string, unknown> {
  return {
    record_id: input.recordId,
    patient_id: input.patientId,
    organization_id: input.organizationId,
    doctor_id: input.doctorId,
    version: input.version,
    timestamp: input.timestamp.toISOString(),
    encrypted_payload_hash: sha256Hex(input.encryptedPayload),
  };
}

export function computeContentHash(input: ContentHashInput): string {
  return sha256(canonicalize(contentHashPreimage(input))).toString("hex");
}

/**
 * Recomputes the hash from a stored row and compares it to the stored value.
 *
 * Plain string equality is correct here: a content hash is public integrity
 * metadata, not a secret, so there is no timing channel worth defending.
 */
export function verifyContentHash(
  input: ContentHashInput,
  storedContentHash: string,
): boolean {
  return computeContentHash(input) === storedContentHash;
}
