import { expectedKeyFor } from "@/lib/chain/verify";
import { prisma } from "@/lib/db";

import { inclusionProof, leafFromHex, merkleRoot, verifyInclusion } from "./tree";
import { checkBatchSignature } from "./verify";

/**
 * A Merkle inclusion proof for one record: HASHES AND POSITIONS ONLY.
 *
 * The response names the record id the caller asked about, its leaf (the
 * stored recordHash), its 0-based index in the batch, the batch's range,
 * leaf count and signed root, and the sibling hashes from leaf to root. No
 * ciphertext, no routing metadata (patient, doctor, record type), nothing
 * that was ever encrypted. Anyone holding the root (for example from an
 * external anchor) can check the proof with RFC 9162's algorithm.
 *
 * The proof is built from the STORED recordHash values of the batch's range,
 * the same values the root was built from at sealing. `checks` reports what
 * the server found when it verified the proof itself: the proof reaches the
 * signed root, the batch signature verifies, and the range is complete.
 */

export type InclusionProofResult =
  | { found: false }
  | { found: true; proof: RecordInclusionProof };

export type RecordInclusionProof =
  | {
      status: "PENDING_BATCH";
      recordId: string;
      leaf: string;
    }
  | {
      status: "INCLUDED" | "BATCH_DAMAGED";
      recordId: string;
      leaf: string;
      leafIndex: number;
      batch: {
        batchSeq: number;
        fromChainSeq: number;
        toChainSeq: number;
        leafCount: number;
        root: string;
      };
      /** Sibling hashes, innermost first (RFC 9162 audit path). */
      path: string[];
      checks: {
        proofReachesSignedRoot: boolean;
        batchSignatureValid: boolean;
        rangeComplete: boolean;
      };
    };

export async function getInclusionProof(recordId: string): Promise<InclusionProofResult> {
  const record = await prisma.medicalRecord.findUnique({
    where: { id: recordId },
    select: { organizationId: true, chainSeq: true, recordHash: true },
  });
  if (!record) return { found: false };

  const batch = await prisma.merkleBatch.findFirst({
    where: {
      organizationId: record.organizationId,
      fromChainSeq: { lte: record.chainSeq },
      toChainSeq: { gte: record.chainSeq },
    },
  });
  if (!batch) {
    return {
      found: true,
      proof: { status: "PENDING_BATCH", recordId, leaf: record.recordHash },
    };
  }

  const rows = await prisma.medicalRecord.findMany({
    where: {
      organizationId: record.organizationId,
      chainSeq: { gte: batch.fromChainSeq, lte: batch.toChainSeq },
    },
    select: { chainSeq: true, recordHash: true },
    orderBy: { chainSeq: "asc" },
  });

  const rangeComplete =
    rows.length === batch.leafCount &&
    rows.every((row, i) => row.chainSeq === batch.fromChainSeq + i);

  const key = await expectedKeyFor(record.organizationId);
  const batchSignatureValid = checkBatchSignature(batch, key) === "VALID";

  const leafIndex = record.chainSeq - batch.fromChainSeq;
  let path: string[] = [];
  let proofReachesSignedRoot = false;

  if (rangeComplete) {
    try {
      const leaves = rows.map((row) => leafFromHex(row.recordHash));
      path = inclusionProof(leaves, leafIndex).map((h) => h.toString("hex"));
      proofReachesSignedRoot =
        merkleRoot(leaves).toString("hex") === batch.root &&
        verifyInclusion({
          leaf: leafFromHex(record.recordHash),
          index: leafIndex,
          leafCount: batch.leafCount,
          proof: path.map((h) => Buffer.from(h, "hex")),
          root: Buffer.from(batch.root, "hex"),
        });
    } catch {
      path = [];
      proofReachesSignedRoot = false;
    }
  }

  const intact = rangeComplete && proofReachesSignedRoot && batchSignatureValid;

  return {
    found: true,
    proof: {
      status: intact ? "INCLUDED" : "BATCH_DAMAGED",
      recordId,
      leaf: record.recordHash,
      leafIndex,
      batch: {
        batchSeq: batch.batchSeq,
        fromChainSeq: batch.fromChainSeq,
        toChainSeq: batch.toChainSeq,
        leafCount: batch.leafCount,
        root: batch.root,
      },
      path,
      checks: { proofReachesSignedRoot, batchSignatureValid, rangeComplete },
    },
  };
}
