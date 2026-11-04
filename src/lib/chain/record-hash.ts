import { hashObject, sha256Hex } from "@/lib/crypto";

/**
 * The record hash: what each record's signature covers and what the next
 * record in the org chain links to.
 *
 * ─── Why not contentHash? ─────────────────────────────────────────────────
 *
 * `contentHash` (lib/records/content-hash.ts) is unsigned and covers the
 * payload header only. Anyone with write access can edit a row and recompute
 * it. The record hash adds the chain link (`previousHash`) and the signing key
 * identity, and it is the value the org key signs. Chaining on contentHash
 * would leave the links themselves, and every field it omits, outside the
 * chain.
 *
 * ─── Why it is stored AND derivable ───────────────────────────────────────
 *
 * The `recordHash` column exists so the next append can link to it without
 * recomputing, and so an operator can eyeball a chain in psql. It is never
 * trusted. `verifyChain` and `verifyRecordSignature` recompute it from the
 * row's own fields every time and verify the signature against the
 * recomputed value. A stored hash the verifier did not derive itself proves
 * nothing, because an attacker who can edit a row can edit that column too.
 *
 * ─── Canonical object, never a joined string ──────────────────────────────
 *
 * Fields go through `canonicalize()` (sorted-key JSON, via `hashObject`), never
 * `a || b || c`. Joined strings are ambiguous ("ab"+"c" == "a"+"bc"); a JSON
 * object with named fields is not.
 *
 * ─── Field set ────────────────────────────────────────────────────────────
 *
 * The specified core is { recordId, patientId, organizationId, version,
 * encryptedPayloadHash, previousHash, timestamp }. On top of that the hash
 * covers:
 *
 *   - doctorId, createdBy, recordType, previousVersionId. These are routing
 *     and provenance metadata. Without them, an attacker could re-attribute a
 *     record to another clinician, relabel a PRESCRIPTION as a LAB_RESULT, or
 *     re-point a version link, and still pass verification.
 *   - envelopeHash over { wrappedDek, iv, authTag }. AES-GCM would catch a
 *     change to these at decrypt time, but the verifier never decrypts and
 *     needs no KMS. Covering them here lets it flag the change without either.
 *   - signingKeyRef, keyVersion. The signature binds the record to the key it
 *     claims, so the key metadata cannot be relabelled.
 *   - domain. Separates record signatures from anchor signatures made with the
 *     same org key, so one can never be presented as the other.
 *
 * Changing this preimage is a breaking change to every stored signature.
 */

/**
 * `previousHash` of the first record in every organisation's chain: 32 zero
 * bytes, hex-encoded.
 *
 * It is a constant, not a secret. Per-org separation comes from
 * `organizationId` being inside every record hash, so the first record of one
 * org's chain cannot be spliced into another's.
 */
export const GENESIS_HASH = "0".repeat(64);

export const RECORD_HASH_DOMAIN = "medrec.record-chain.v1";

export interface RecordHashInput {
  recordId: string;
  patientId: string;
  organizationId: string;
  doctorId: string;
  createdBy: string;
  recordType: string;
  version: number;
  previousVersionId: string | null;
  /** The AES-GCM ciphertext exactly as stored. */
  encryptedPayload: Uint8Array;
  wrappedDek: Uint8Array;
  iv: Uint8Array;
  authTag: Uint8Array;
  previousHash: string;
  timestamp: Date;
  signingKeyRef: string;
  keyVersion: number;
}

/** The canonical object that gets hashed. Exported so tests can inspect it. */
export function recordHashPreimage(
  input: RecordHashInput,
): Record<string, unknown> {
  return {
    domain: RECORD_HASH_DOMAIN,
    recordId: input.recordId,
    patientId: input.patientId,
    organizationId: input.organizationId,
    doctorId: input.doctorId,
    createdBy: input.createdBy,
    recordType: input.recordType,
    version: input.version,
    previousVersionId: input.previousVersionId,
    encryptedPayloadHash: sha256Hex(Buffer.from(input.encryptedPayload)),
    envelopeHash: hashObject({
      wrappedDek: Buffer.from(input.wrappedDek),
      iv: Buffer.from(input.iv),
      authTag: Buffer.from(input.authTag),
    }).toString("hex"),
    previousHash: input.previousHash,
    timestamp: input.timestamp.toISOString(),
    signingKeyRef: input.signingKeyRef,
    keyVersion: input.keyVersion,
  };
}

/** The 32-byte digest that is signed. */
export function computeRecordHash(input: RecordHashInput): Buffer {
  return hashObject(recordHashPreimage(input));
}

export function computeRecordHashHex(input: RecordHashInput): string {
  return computeRecordHash(input).toString("hex");
}

// ---------------------------------------------------------------------------
// Anchor hash
// ---------------------------------------------------------------------------

export const ANCHOR_HASH_DOMAIN = "medrec.chain-anchor.v1";

export interface AnchorHashInput {
  organizationId: string;
  headHash: string;
  count: number;
  timestamp: Date;
  signingKeyRef: string;
  keyVersion: number;
}

/**
 * What a SignedAnchor signs. Not the bare head hash: binding the org and the
 * count means an anchor cannot be replayed onto another org's chain, or onto
 * a different length of the same one.
 */
export function anchorHashPreimage(
  input: AnchorHashInput,
): Record<string, unknown> {
  return {
    domain: ANCHOR_HASH_DOMAIN,
    organizationId: input.organizationId,
    headHash: input.headHash,
    count: input.count,
    timestamp: input.timestamp.toISOString(),
    signingKeyRef: input.signingKeyRef,
    keyVersion: input.keyVersion,
  };
}

export function computeAnchorHash(input: AnchorHashInput): Buffer {
  return hashObject(anchorHashPreimage(input));
}
