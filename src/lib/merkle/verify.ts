import { Prisma } from "@/generated/prisma/client";
import { CHAIN_RECORD_SELECT, computeRecordHash, type ChainRecordRow } from "@/lib/chain";
import { expectedKeyFor, type ExpectedKey } from "@/lib/chain/verify";
import { verify } from "@/lib/crypto";
import { prisma } from "@/lib/db";

import { computeMerkleBatchHash } from "./batch-hash";
import { merkleRoot } from "./tree";

/**
 * Verification of an organisation's Merkle batches.
 *
 * Public material only (the org PUBLIC key and the rows). Nothing is
 * decrypted: ciphertext is read only so each record's own hash can be
 * recomputed, exactly as verifyChain does.
 *
 * For each batch, in batchSeq order:
 *
 *   1. batchSeq is the next number; the range starts one past the previous
 *      batch's end (no gap, no overlap); leafCount = to - from + 1.
 *   2. The signature verifies, under the org's current key, over the batch
 *      preimage RECOMPUTED from the row's own columns. A missing signature is
 *      INVALID, never "unsigned".
 *   3. The records actually present in [from, to] number exactly leafCount
 *      (a deleted record inside a sealed range shows up here, even where no
 *      chain anchor covers it).
 *   4. The root RECOMPUTED from those records' stored recordHash values
 *      equals the signed root.
 *   5. Each leaf's stored recordHash equals the hash RECOMPUTED from its own
 *      row, so a record edited without touching its recordHash column is
 *      also a Merkle failure, not only a chain failure.
 *
 * Records after the last batch are PENDING_BATCH: reported with a count, not
 * a failure. They are the open window.
 */

export type MerkleFailure =
  | "BATCH_SEQUENCE_GAP"
  | "RANGE_GAP"
  | "RANGE_OVERLAP"
  | "LEAF_COUNT_INCONSISTENT"
  | "LEAF_COUNT_MISMATCH"
  | "ROOT_MISMATCH"
  | "LEAF_HASH_MISMATCH"
  | "SIGNATURE_MISSING"
  | "WRONG_SIGNING_KEY"
  | "SIGNATURE_INVALID";

export interface MerkleBatchRow {
  id: string;
  organizationId: string;
  batchSeq: number;
  fromChainSeq: number;
  toChainSeq: number;
  leafCount: number;
  root: string;
  signature: Uint8Array;
  signingKeyRef: string;
  keyVersion: number;
  signedAt: Date;
}

export interface MerkleBatchCheck {
  batchSeq: number;
  batchId: string;
  fromChainSeq: number;
  toChainSeq: number;
  leafCount: number;
  /** Records actually present in [fromChainSeq, toChainSeq]. */
  recordsPresent: number;
  signedRoot: string;
  /** Root recomputed from the stored recordHash values present in the range. */
  recomputedRoot: string | null;
  signatureValid: boolean;
  /** chainSeqs whose stored recordHash is not the hash of their own row. */
  leafHashMismatches: number[];
  failures: MerkleFailure[];
}

export interface PendingBatch {
  status: "PENDING_BATCH";
  count: number;
  fromChainSeq: number;
  toChainSeq: number;
}

export interface MerkleVerificationReport {
  organizationId: string;
  valid: boolean;
  batchCount: number;
  /** Last chainSeq covered by a batch (0 when none). */
  sealedThrough: number;
  storedHead: { batchCount: number; sealedThrough: number } | null;
  storedHeadMatches: boolean;
  batches: MerkleBatchCheck[];
  firstBrokenBatch: MerkleBatchCheck | null;
  pending: PendingBatch | null;
  verifiedAt: string;
}

type SignatureCheck = "VALID" | "SIGNATURE_MISSING" | "WRONG_SIGNING_KEY" | "SIGNATURE_INVALID";

/** Also used by the inclusion-proof endpoint. */
export function checkBatchSignature(
  batch: MerkleBatchRow,
  key: ExpectedKey | null,
): SignatureCheck {
  if (!batch.signature || batch.signature.byteLength === 0) return "SIGNATURE_MISSING";
  if (
    !key ||
    !key.publicKeyPem ||
    batch.signingKeyRef !== key.keyRef ||
    batch.keyVersion !== key.keyVersion
  ) {
    return "WRONG_SIGNING_KEY";
  }
  const digest = computeMerkleBatchHash({
    organizationId: batch.organizationId,
    batchSeq: batch.batchSeq,
    fromChainSeq: batch.fromChainSeq,
    toChainSeq: batch.toChainSeq,
    leafCount: batch.leafCount,
    root: batch.root,
    signingKeyRef: batch.signingKeyRef,
    keyVersion: batch.keyVersion,
  });
  return verify(key.publicKeyPem, digest, Buffer.from(batch.signature))
    ? "VALID"
    : "SIGNATURE_INVALID";
}

function ownHash(row: ChainRecordRow): string {
  return computeRecordHash({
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
    previousHash: row.previousHash,
    timestamp: row.timestamp,
    signingKeyRef: row.signingKeyRef,
    keyVersion: row.keyVersion,
  }).toString("hex");
}

function safeRoot(hexLeaves: string[]): string | null {
  if (hexLeaves.length === 0) return null;
  if (!hexLeaves.every((h) => /^[0-9a-f]{64}$/.test(h))) return null;
  return merkleRoot(hexLeaves.map((h) => Buffer.from(h, "hex"))).toString("hex");
}

/**
 * The pure core: judges batches against records. Exported so the checks
 * (including the ones a CHECK constraint makes unstorable, such as an empty
 * signature) can be tested on fabricated rows.
 */
export function checkMerkleBatches(input: {
  organizationId: string;
  batches: ReadonlyArray<MerkleBatchRow>;
  /** The org's records, any order. */
  records: ReadonlyArray<Pick<ChainRecordRow, "chainSeq" | "recordHash"> & { ownHash: string }>;
  key: ExpectedKey | null;
  storedHead: { batchCount: number; sealedThrough: number } | null;
}): Omit<MerkleVerificationReport, "verifiedAt"> {
  const bySeq = new Map(input.records.map((r) => [r.chainSeq, r]));
  const sorted = [...input.batches].sort((a, b) => a.batchSeq - b.batchSeq);

  const checks: MerkleBatchCheck[] = [];
  let expectedFrom = 1;

  sorted.forEach((batch, index) => {
    const failures: MerkleFailure[] = [];

    if (batch.batchSeq !== index + 1) failures.push("BATCH_SEQUENCE_GAP");
    if (batch.fromChainSeq > expectedFrom) failures.push("RANGE_GAP");
    if (batch.fromChainSeq < expectedFrom) failures.push("RANGE_OVERLAP");
    if (batch.leafCount !== batch.toChainSeq - batch.fromChainSeq + 1 || batch.leafCount < 1) {
      failures.push("LEAF_COUNT_INCONSISTENT");
    }

    const signature = checkBatchSignature(batch, input.key);
    if (signature !== "VALID") failures.push(signature);

    const present: Array<{ chainSeq: number; recordHash: string; ownHash: string }> = [];
    for (let seq = batch.fromChainSeq; seq <= batch.toChainSeq; seq++) {
      const record = bySeq.get(seq);
      if (record) present.push(record);
    }
    if (present.length !== batch.leafCount) failures.push("LEAF_COUNT_MISMATCH");

    const recomputedRoot = safeRoot(present.map((r) => r.recordHash));
    if (recomputedRoot !== batch.root) failures.push("ROOT_MISMATCH");

    const leafHashMismatches = present
      .filter((r) => r.recordHash !== r.ownHash)
      .map((r) => r.chainSeq);
    if (leafHashMismatches.length > 0) failures.push("LEAF_HASH_MISMATCH");

    checks.push({
      batchSeq: batch.batchSeq,
      batchId: batch.id,
      fromChainSeq: batch.fromChainSeq,
      toChainSeq: batch.toChainSeq,
      leafCount: batch.leafCount,
      recordsPresent: present.length,
      signedRoot: batch.root,
      recomputedRoot,
      signatureValid: signature === "VALID",
      leafHashMismatches,
      failures,
    });

    expectedFrom = Math.max(expectedFrom, batch.toChainSeq + 1);
  });

  const sealedThrough = sorted.length > 0 ? sorted.at(-1)!.toChainSeq : 0;
  const pendingSeqs = input.records
    .map((r) => r.chainSeq)
    .filter((seq) => seq > sealedThrough);
  const pending: PendingBatch | null =
    pendingSeqs.length > 0
      ? {
          status: "PENDING_BATCH",
          count: pendingSeqs.length,
          fromChainSeq: sealedThrough + 1,
          toChainSeq: Math.max(...pendingSeqs),
        }
      : null;

  const storedHeadMatches = input.storedHead
    ? input.storedHead.batchCount === sorted.length &&
      input.storedHead.sealedThrough === sealedThrough
    : sorted.length === 0;

  const firstBrokenBatch = checks.find((c) => c.failures.length > 0) ?? null;

  return {
    organizationId: input.organizationId,
    valid: firstBrokenBatch === null && storedHeadMatches,
    batchCount: sorted.length,
    sealedThrough,
    storedHead: input.storedHead,
    storedHeadMatches,
    batches: checks,
    firstBrokenBatch,
    pending,
  };
}

/** Reads batches, records and the merkle head in one REPEATABLE READ snapshot. */
export async function verifyMerkleBatches(
  organizationId: string,
): Promise<MerkleVerificationReport> {
  const [batches, records, storedHead] = await prisma.$transaction(
    [
      prisma.merkleBatch.findMany({ where: { organizationId }, orderBy: { batchSeq: "asc" } }),
      prisma.medicalRecord.findMany({
        where: { organizationId },
        select: CHAIN_RECORD_SELECT,
        orderBy: { chainSeq: "asc" },
      }),
      prisma.merkleHead.findUnique({
        where: { organizationId },
        select: { batchCount: true, sealedThrough: true },
      }),
    ],
    { isolationLevel: Prisma.TransactionIsolationLevel.RepeatableRead },
  );

  const key = await expectedKeyFor(organizationId);

  return {
    ...checkMerkleBatches({
      organizationId,
      batches,
      records: records.map((row) => ({
        chainSeq: row.chainSeq,
        recordHash: row.recordHash,
        ownHash: ownHash(row),
      })),
      key,
      storedHead,
    }),
    verifiedAt: new Date().toISOString(),
  };
}
