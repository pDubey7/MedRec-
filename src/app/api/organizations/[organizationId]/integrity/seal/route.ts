import { actorOf } from "@/lib/audit";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { ok } from "@/lib/http/responses";
import { sealMerkleBatch } from "@/lib/merkle";

export const runtime = "nodejs";

/**
 * POST /api/organizations/:organizationId/integrity/seal — seal a Merkle batch.
 *
 * Seals every record not yet in a batch, up to the chain head as read inside
 * the sealing transaction. The batch and its MERKLE_BATCH_SEAL audit event
 * (actor: this administrator) commit together or not at all; the service
 * then marks the request audited so guard() does not write a second event.
 *
 * Nothing to seal is a no-op: 200 with `sealed: false` and no batch. That
 * request is still audited, by guard(), as MERKLE_BATCH_SEAL SUCCESS.
 *
 * The response carries the batch's range, leaf count, root and batch number.
 * No signature bytes and no record data.
 *
 * Authorisation: `integrity-report-review` (HOSPITAL_ADMIN of this org,
 * purpose OPERATIONS), action `create`.
 */
export const POST = guard<{ organizationId: string }>(
  {
    audit: { action: "MERKLE_BATCH_SEAL", successResult: "SUCCESS" },
    authorize: {
      action: "create",
      purpose: purposeFromHeader,
      resource: ({ params }) => ({
        type: "IntegrityReport" as const,
        id: params.organizationId,
        organizationId: params.organizationId,
      }),
    },
  },
  async ({ params, principal, authz, audit }) => {
    const result = await sealMerkleBatch(params.organizationId, {
      actor: actorOf(principal),
      audit,
    });
    if (!result.sealed) {
      return ok({
        sealed: false,
        sealedThrough: result.sealedThrough,
        chainLength: result.chainLength,
        authz,
      });
    }
    const { batch } = result;
    return ok({
      sealed: true,
      batch: {
        id: batch.id,
        batchSeq: batch.batchSeq,
        fromChainSeq: batch.fromChainSeq,
        toChainSeq: batch.toChainSeq,
        leafCount: batch.leafCount,
        root: batch.root,
        signedAt: batch.signedAt.toISOString(),
      },
      authz,
    });
  },
);
