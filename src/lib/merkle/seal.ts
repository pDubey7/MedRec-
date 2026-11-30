import type { MerkleBatch, Prisma } from "@/generated/prisma/client";
import { appendAuditEventTx } from "@/lib/audit/append";
import {
  AUDIT_REASONS,
  systemActor,
  type AuditActor,
  type ServiceAuditContext,
} from "@/lib/audit/schema";
import {
  CHAIN_TX_OPTIONS,
  requireOrgSigningKey,
  signDigest,
  toBytes,
} from "@/lib/chain/head";
import { prisma } from "@/lib/db";

import { computeMerkleBatchHash } from "./batch-hash";
import { leafFromHex, merkleRoot } from "./tree";

/**
 * Sealing a Merkle batch: one signed root over every record of the org chain
 * that no batch covers yet, up to the chain head as read INSIDE the
 * transaction.
 *
 * ─── LOCK ORDER ───────────────────────────────────────────────────────────
 *
 *   record chain head (chain_heads)   FIRST   FOR SHARE
 *   merkle head       (merkle_heads)  SECOND  FOR UPDATE
 *   audit head        (audit_heads)   LAST    FOR UPDATE (appendAuditEventTx)
 *
 * This extends the existing global order (record head first, audit head
 * last) by slotting merkle_heads between them. No path takes merkle_heads
 * before chain_heads, or audit_heads before merkle_heads, so the wait-for
 * graph stays acyclic.
 *
 * Why FOR SHARE on the record head, not FOR UPDATE: sealing does not move
 * the head; it needs the head to be STABLE for the whole transaction. FOR
 * SHARE waits for any in-flight append (which holds FOR UPDATE) to commit,
 * then blocks new appends until the seal commits. So the head read here is
 * still the head at COMMIT: when a batch commits, it covers the chain
 * exactly up to its head at that instant, and an append can never land
 * between "read the head" and "sign the range". Two concurrent seals can
 * both hold the share lock; they serialise on the merkle head, which is
 * the lock that actually guards the batch sequence. An exclusive lock would
 * add only contention between sealers.
 *
 * Honest note: the share lock is NOT what makes the sealed range complete.
 * appendSignedRecord inserts the record and advances the head in one
 * transaction, so any committed head count already implies every record up
 * to it is committed. Under READ COMMITTED, even an unlocked read would
 * see a consistent range (and the RANGE_INCOMPLETE check below would catch
 * a hole). The lock buys stability and the uniform lock order, at the cost
 * of holding appends back for one KMS sign per seal.
 *
 * ─── FAIL-CLOSED ──────────────────────────────────────────────────────────
 *
 * The MERKLE_BATCH_SEAL audit event is written in the same transaction,
 * after the batch INSERT. If it cannot be written, the batch and the head
 * advance roll back with it.
 *
 * Nothing to seal (every record already batched, or an empty chain) is a
 * no-op: no batch, no head change, no audit event from this function. (An
 * HTTP request that triggered it is still audited by guard().)
 *
 * What is sealed is the STORED recordHash of each record. The sealer does
 * not re-verify records; like signChainHead, it attests to the chain as
 * stored at the moment of sealing. verifyEverything checks both.
 */

export class MerkleError extends Error {
  constructor(
    message: string,
    readonly code: "RANGE_INCOMPLETE" | "HEAD_INVARIANT",
  ) {
    super(message);
    this.name = "MerkleError";
  }
}

interface LockedMerkleHead {
  batchCount: number;
  sealedThrough: number;
}

/** Insert-if-absent then FOR UPDATE, as lockChainHead does. */
export async function lockMerkleHead(
  tx: Prisma.TransactionClient,
  organizationId: string,
): Promise<LockedMerkleHead> {
  await tx.$executeRaw`
    INSERT INTO "merkle_heads" ("organizationId", "batchCount", "sealedThrough", "updatedAt")
    VALUES (${organizationId}::uuid, 0, 0, now())
    ON CONFLICT ("organizationId") DO NOTHING
  `;
  const rows = await tx.$queryRaw<LockedMerkleHead[]>`
    SELECT "batchCount", "sealedThrough"
    FROM "merkle_heads"
    WHERE "organizationId" = ${organizationId}::uuid
    FOR UPDATE
  `;
  const head = rows[0];
  if (!head) {
    throw new MerkleError(`Merkle head for ${organizationId} could not be locked`, "HEAD_INVARIANT");
  }
  return head;
}

/** The record chain head, share-locked. Null when the org has no chain yet. */
async function shareLockChainHead(
  tx: Prisma.TransactionClient,
  organizationId: string,
): Promise<{ count: number } | null> {
  const rows = await tx.$queryRaw<{ count: number }[]>`
    SELECT "count"
    FROM "chain_heads"
    WHERE "organizationId" = ${organizationId}::uuid
    FOR SHARE
  `;
  return rows[0] ?? null;
}

export type SealResult =
  | { sealed: true; batch: MerkleBatch }
  | { sealed: false; sealedThrough: number; chainLength: number };

export interface SealOptions {
  /** Defaults to SYSTEM for this org (scheduled job, script). */
  actor?: AuditActor;
  /** The admitting access decision, when called from an HTTP route. */
  audit?: ServiceAuditContext;
}

export async function sealMerkleBatch(
  organizationId: string,
  options: SealOptions = {},
): Promise<SealResult> {
  const actor = options.actor ?? systemActor(organizationId);

  const result = await prisma.$transaction(async (tx): Promise<SealResult> => {
    // 1. Record chain head FIRST (shared).
    const chainHead = await shareLockChainHead(tx, organizationId);
    const chainLength = chainHead?.count ?? 0;

    // 2. Merkle head SECOND (exclusive).
    const merkleHead = await lockMerkleHead(tx, organizationId);
    if (chainLength <= merkleHead.sealedThrough) {
      return { sealed: false, sealedThrough: merkleHead.sealedThrough, chainLength };
    }

    const key = await requireOrgSigningKey(tx, organizationId);

    const fromChainSeq = merkleHead.sealedThrough + 1;
    const toChainSeq = chainLength;
    const leafCount = toChainSeq - fromChainSeq + 1;

    const rows = await tx.medicalRecord.findMany({
      where: { organizationId, chainSeq: { gte: fromChainSeq, lte: toChainSeq } },
      select: { chainSeq: true, recordHash: true },
      orderBy: { chainSeq: "asc" },
    });

    // Refuse to vouch for a range with a hole in it.
    if (
      rows.length !== leafCount ||
      rows.some((row, i) => row.chainSeq !== fromChainSeq + i)
    ) {
      throw new MerkleError(
        `Records ${fromChainSeq}..${toChainSeq} of ${organizationId} are not all present; refusing to seal`,
        "RANGE_INCOMPLETE",
      );
    }

    const root = merkleRoot(rows.map((row) => leafFromHex(row.recordHash))).toString("hex");
    const batchSeq = merkleHead.batchCount + 1;

    const digest = computeMerkleBatchHash({
      organizationId,
      batchSeq,
      fromChainSeq,
      toChainSeq,
      leafCount,
      root,
      signingKeyRef: key.keyRef,
      keyVersion: key.keyVersion,
    });
    const signature = await signDigest(key.keyRef, digest);
    const signedAt = new Date();

    const batch = await tx.merkleBatch.create({
      data: {
        id: crypto.randomUUID(),
        organizationId,
        batchSeq,
        fromChainSeq,
        toChainSeq,
        leafCount,
        root,
        signature: toBytes(signature),
        signingKeyRef: key.keyRef,
        keyVersion: key.keyVersion,
        signedAt,
      },
    });

    // Compare-and-set on what we locked; a lost lock fails loudly.
    const advanced = await tx.merkleHead.updateMany({
      where: { organizationId, batchCount: merkleHead.batchCount },
      data: { batchCount: batchSeq, sealedThrough: toChainSeq, updatedAt: signedAt },
    });
    if (advanced.count !== 1) {
      throw new MerkleError(`Merkle head for ${organizationId} moved while locked`, "HEAD_INVARIANT");
    }

    // 3. Audit head LAST. PHI-free: the org id and fixed strings only.
    await appendAuditEventTx(tx, {
      ...actor,
      action: "MERKLE_BATCH_SEAL",
      targetType: "IntegrityReport",
      targetId: organizationId,
      targetOrganizationId: organizationId,
      result: "SUCCESS",
      purpose: options.audit?.purpose ?? null,
      policy: options.audit?.policy ?? null,
      reason: options.audit?.reason ?? AUDIT_REASONS.MERKLE_BATCH_SEALED,
    });

    return { sealed: true, batch };
  }, CHAIN_TX_OPTIONS);

  // Committed, batch and its audit event together.
  if (result.sealed) options.audit?.markCommitted();
  return result;
}
