import { Prisma } from "@/generated/prisma/client";
import { getKms, verify } from "@/lib/crypto";
import { prisma } from "@/lib/db";

import {
  computeAnchorHash,
  computeRecordHash,
  GENESIS_HASH,
  type RecordHashInput,
} from "./record-hash";

/**
 * Verification of per-record signatures, the hash chain and the signed anchor.
 *
 * Needs only public material: the org PUBLIC key (fetched from the KMS by
 * reference, which a real KMS serves without any signing privilege) and the
 * rows themselves. No decryption and no private key.
 *
 * Verification is binary. Every committed record must carry a valid
 * previousHash and a valid signature. An empty or missing signature is
 * INVALID. It is never "unsigned" and never "unanchored", because the append
 * path makes those states impossible for a legitimate row.
 *
 * On invariant 3 (no oracles): the low-level `verify()` stays a plain boolean
 * that throws nothing, and `verifyRecordSignature` returns only a boolean. The
 * chain report does name failure kinds (hash mismatch vs broken link vs bad
 * signature), because naming the first broken link is its purpose. It works
 * on stored rows, not on attacker-chosen ciphertext, so it gives no
 * decryption oracle.
 */

/** Columns the verifier needs. Includes ciphertext (hashed, never decrypted). */
export const CHAIN_RECORD_SELECT = {
  id: true,
  patientId: true,
  organizationId: true,
  doctorId: true,
  createdBy: true,
  recordType: true,
  version: true,
  previousVersionId: true,
  encryptedPayload: true,
  wrappedDek: true,
  iv: true,
  authTag: true,
  chainSeq: true,
  previousHash: true,
  recordHash: true,
  signature: true,
  signingKeyRef: true,
  keyVersion: true,
  timestamp: true,
} as const;

export type ChainRecordRow = Prisma.MedicalRecordGetPayload<{
  select: typeof CHAIN_RECORD_SELECT;
}>;

function hashInput(row: ChainRecordRow, previousHash: string): RecordHashInput {
  return {
    recordId: row.id,
    patientId: row.patientId,
    organizationId: row.organizationId,
    doctorId: row.doctorId,
    createdBy: row.createdBy,
    recordType: row.recordType,
    version: row.version,
    previousVersionId: row.previousVersionId,
    encryptedPayload: row.encryptedPayload,
    wrappedDek: row.wrappedDek,
    iv: row.iv,
    authTag: row.authTag,
    previousHash,
    timestamp: row.timestamp,
    signingKeyRef: row.signingKeyRef,
    keyVersion: row.keyVersion,
  };
}

/** The key a record must have been signed with: its org's current key. */
export interface ExpectedKey {
  keyRef: string;
  keyVersion: number;
  /** Null when the reference no longer resolves; every signature then fails. */
  publicKeyPem: string | null;
}

/** Also used by lib/audit, whose events are signed by the same org key. */
export async function expectedKeyFor(
  organizationId: string,
  client: Pick<Prisma.TransactionClient, "organization"> = prisma,
): Promise<ExpectedKey | null> {
  const org = await client.organization.findUnique({
    where: { id: organizationId },
    select: { publicKeyRef: true, signingKeyVersion: true },
  });
  if (!org?.publicKeyRef) return null;

  let publicKeyPem: string | null = null;
  try {
    publicKeyPem = await getKms().getPublicKey(org.publicKeyRef);
  } catch {
    publicKeyPem = null;
  }

  return {
    keyRef: org.publicKeyRef,
    keyVersion: org.signingKeyVersion,
    publicKeyPem,
  };
}

type SignatureCheck = "VALID" | "SIGNATURE_MISSING" | "WRONG_SIGNING_KEY" | "SIGNATURE_INVALID";

function checkSignature(
  row: ChainRecordRow,
  key: ExpectedKey | null,
): SignatureCheck {
  if (!row.signature || row.signature.byteLength === 0) {
    return "SIGNATURE_MISSING";
  }

  // The org's key is the authority, not the row's own claim. A row that names
  // some other key, even a real one, is not signed by its organisation.
  //
  // TODO(key rotation): when Organization grows a key history, accept any
  // historical (keyRef, keyVersion) of this org that was active at
  // `row.timestamp`, instead of requiring the current key.
  if (
    !key ||
    !key.publicKeyPem ||
    row.signingKeyRef !== key.keyRef ||
    row.keyVersion !== key.keyVersion
  ) {
    return "WRONG_SIGNING_KEY";
  }

  // The signature is checked against a hash RECOMPUTED from the row, never
  // against the stored recordHash column.
  const digest = computeRecordHash(hashInput(row, row.previousHash));
  return verify(key.publicKeyPem, digest, Buffer.from(row.signature))
    ? "VALID"
    : "SIGNATURE_INVALID";
}

/**
 * True iff the record's signature verifies, under its organisation's key,
 * over a record hash recomputed from the record's own stored fields.
 *
 * Deliberately a bare boolean: every failure reason looks the same.
 */
export async function verifyRecordSignature(
  record: ChainRecordRow,
): Promise<boolean> {
  try {
    const key = await expectedKeyFor(record.organizationId);
    return checkSignature(record, key) === "VALID";
  } catch {
    return false;
  }
}

/**
 * Loads a record by id and verifies its signature. `found: false` means there
 * is no such record; a found record is either valid or not, with no reason
 * given.
 */
export async function verifyStoredRecordSignature(
  recordId: string,
): Promise<{ found: false } | { found: true; valid: boolean }> {
  const row = await prisma.medicalRecord.findUnique({
    where: { id: recordId },
    select: CHAIN_RECORD_SELECT,
  });
  if (!row) return { found: false };
  return { found: true, valid: await verifyRecordSignature(row) };
}

// ---------------------------------------------------------------------------
// Chain verification
// ---------------------------------------------------------------------------

export type RecordFailure =
  /** chainSeq is not the next position: a record was removed or reordered. */
  | "SEQUENCE_GAP"
  /** The stored recordHash column does not match the row's fields. */
  | "RECORD_HASH_MISMATCH"
  /** previousHash does not equal the recomputed hash of the record before. */
  | "BROKEN_LINK"
  | "SIGNATURE_MISSING"
  | "WRONG_SIGNING_KEY"
  | "SIGNATURE_INVALID";

export interface RecordCheck {
  chainSeq: number;
  recordId: string;
  failures: RecordFailure[];
}

export interface BrokenLink {
  /** Position in the chain the walker expected at this point (1-based). */
  position: number;
  chainSeq: number;
  recordId: string;
  failures: RecordFailure[];
  /** What previousHash should be: the recomputed hash of the record before. */
  expectedPreviousHash: string;
  storedPreviousHash: string;
  storedRecordHash: string;
  /** The hash of this row's own stored fields: what its signature should cover. */
  recomputedRecordHash: string;
}

export type AnchorStatus =
  /** Signature valid and its head matches the recomputed chain at its count. */
  | "VALID"
  /** No anchor has ever been signed for this org. */
  | "NONE"
  | "SIGNATURE_INVALID"
  /** The anchored head hash differs from the recomputed chain at that count. */
  | "HEAD_MISMATCH"
  /** The anchor vouches for more records than exist: the chain was truncated. */
  | "COUNT_EXCEEDS_CHAIN";

export interface AnchorCheck {
  status: AnchorStatus;
  anchorId?: string;
  count?: number;
  anchoredHeadHash?: string;
  recomputedHeadHashAtCount?: string;
  signatureValid?: boolean;
  timestamp?: string;
}

export interface ChainVerificationReport {
  organizationId: string;
  valid: boolean;
  length: number;
  genesisHash: string;
  /** Fold of the chain from genesis using RECOMPUTED hashes only. */
  recomputedHeadHash: string;
  storedHead: { headHash: string; count: number } | null;
  storedHeadMatches: boolean;
  firstBrokenLink: BrokenLink | null;
  records: RecordCheck[];
  anchor: AnchorCheck;
  verifiedAt: string;
}

/**
 * Walks an organisation's chain from genesis, oldest first.
 *
 * For record i (expected chainSeq i) it:
 *
 *   1. checks chainSeq === i (catches a removed or reordered row),
 *   2. checks previousHash === H(i-1), where H is the RECOMPUTED hash of the
 *      previous record, folded from genesis (this is the link check),
 *   3. recomputes the record's own hash from its stored fields and checks it
 *      against the stored recordHash column,
 *   4. verifies the signature over that recomputed hash with the org key,
 *   5. sets H(i) = hash of record i's fields with previousHash := H(i-1).
 *
 * Step 5 folds the chain on recomputed values only. If record 2 is edited,
 * H(2) changes, so record 3's stored link no longer matches, and every
 * later H differs from what was anchored. The anchor is compared against
 * H(anchor.count), not against any stored column.
 *
 * The walk does not stop at the first failure. It reports every record and
 * names the first one that failed.
 *
 * Reads happen in one REPEATABLE READ snapshot, so an append that commits
 * mid-walk cannot make the stored head disagree with the records read.
 */
export async function verifyChain(
  organizationId: string,
): Promise<ChainVerificationReport> {
  const [rows, storedHead, anchor] = await prisma.$transaction(
    [
      prisma.medicalRecord.findMany({
        where: { organizationId },
        select: CHAIN_RECORD_SELECT,
        orderBy: { chainSeq: "asc" },
      }),
      prisma.chainHead.findUnique({
        where: { organizationId },
        select: { headHash: true, count: true },
      }),
      prisma.signedAnchor.findFirst({
        where: { organizationId },
        orderBy: [{ count: "desc" }, { timestamp: "desc" }],
      }),
    ],
    { isolationLevel: Prisma.TransactionIsolationLevel.RepeatableRead },
  );

  const key = await expectedKeyFor(organizationId);

  // folded[i] = H(i); folded[0] = genesis.
  const folded: string[] = [GENESIS_HASH];
  const records: RecordCheck[] = [];
  let firstBrokenLink: BrokenLink | null = null;

  rows.forEach((row, index) => {
    const position = index + 1;
    const expectedPrevious = folded[index]!;
    const failures: RecordFailure[] = [];

    if (row.chainSeq !== position) failures.push("SEQUENCE_GAP");
    if (row.previousHash !== expectedPrevious) failures.push("BROKEN_LINK");

    const ownHash = computeRecordHash(hashInput(row, row.previousHash)).toString("hex");
    if (row.recordHash !== ownHash) failures.push("RECORD_HASH_MISMATCH");

    const signature = checkSignature(row, key);
    if (signature !== "VALID") failures.push(signature);

    folded.push(
      computeRecordHash(hashInput(row, expectedPrevious)).toString("hex"),
    );

    records.push({ chainSeq: row.chainSeq, recordId: row.id, failures });

    if (failures.length > 0 && !firstBrokenLink) {
      firstBrokenLink = {
        position,
        chainSeq: row.chainSeq,
        recordId: row.id,
        failures,
        expectedPreviousHash: expectedPrevious,
        storedPreviousHash: row.previousHash,
        storedRecordHash: row.recordHash,
        recomputedRecordHash: ownHash,
      };
    }
  });

  const recomputedHeadHash = folded[rows.length]!;

  const storedHeadMatches = storedHead
    ? storedHead.count === rows.length &&
      storedHead.headHash === recomputedHeadHash
    : rows.length === 0;

  const anchorCheck = checkAnchor(anchor, organizationId, folded, key);

  const valid =
    firstBrokenLink === null &&
    storedHeadMatches &&
    (anchorCheck.status === "VALID" || anchorCheck.status === "NONE");

  return {
    organizationId,
    valid,
    length: rows.length,
    genesisHash: GENESIS_HASH,
    recomputedHeadHash,
    storedHead,
    storedHeadMatches,
    firstBrokenLink,
    records,
    anchor: anchorCheck,
    verifiedAt: new Date().toISOString(),
  };
}

function checkAnchor(
  anchor: {
    id: string;
    headHash: string;
    count: number;
    signature: Uint8Array;
    signingKeyRef: string;
    keyVersion: number;
    timestamp: Date;
  } | null,
  organizationId: string,
  folded: string[],
  key: ExpectedKey | null,
): AnchorCheck {
  if (!anchor) return { status: "NONE" };

  const signatureValid =
    !!key?.publicKeyPem &&
    anchor.signingKeyRef === key.keyRef &&
    anchor.keyVersion === key.keyVersion &&
    anchor.signature.byteLength > 0 &&
    verify(
      key.publicKeyPem,
      computeAnchorHash({
        organizationId,
        headHash: anchor.headHash,
        count: anchor.count,
        timestamp: anchor.timestamp,
        signingKeyRef: anchor.signingKeyRef,
        keyVersion: anchor.keyVersion,
      }),
      Buffer.from(anchor.signature),
    );

  const base = {
    anchorId: anchor.id,
    count: anchor.count,
    anchoredHeadHash: anchor.headHash,
    signatureValid,
    timestamp: anchor.timestamp.toISOString(),
  };

  if (!signatureValid) return { status: "SIGNATURE_INVALID", ...base };

  // folded has length+1 entries (index 0 is genesis).
  if (anchor.count > folded.length - 1) {
    return { status: "COUNT_EXCEEDS_CHAIN", ...base };
  }

  const recomputedHeadHashAtCount = folded[anchor.count]!;
  return {
    status:
      recomputedHeadHashAtCount === anchor.headHash ? "VALID" : "HEAD_MISMATCH",
    ...base,
    recomputedHeadHashAtCount,
  };
}
