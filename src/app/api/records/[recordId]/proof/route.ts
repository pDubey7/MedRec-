import { prisma } from "@/lib/db";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { forbidden, ok } from "@/lib/http/responses";
import { getInclusionProof } from "@/lib/merkle";

export const runtime = "nodejs";

/**
 * GET /api/records/:recordId/proof — Merkle inclusion proof for one record.
 *
 * Authorised EXACTLY like GET /api/records/:recordId/signature: the caller
 * must be allowed to read this record under the declared purpose (same
 * resource resolution, same policies). A record that does not exist gets the
 * same flat 403 as one that is off limits.
 *
 * The body is hashes and positions only: the leaf (stored recordHash), its
 * index, the batch's range, leaf count and signed root, and the sibling
 * path. Nothing is decrypted. A record not yet sealed returns
 * status PENDING_BATCH with no path.
 */
export const GET = guard<{ recordId: string }>(
  {
    audit: { action: "RECORD_INCLUSION_PROOF" },
    authorize: {
      action: "read",
      purpose: purposeFromHeader,
      resource: async ({ params }) => {
        const record = await prisma.medicalRecord.findUnique({
          where: { id: params.recordId },
          select: { patientId: true, organizationId: true },
        });

        return {
          type: "MedicalRecord" as const,
          id: params.recordId,
          ...(record ? { patientId: record.patientId } : {}),
          ...(record ? { organizationId: record.organizationId } : {}),
        };
      },
    },
  },
  async ({ params, authz }) => {
    const result = await getInclusionProof(params.recordId);
    if (!result.found) return forbidden();
    return ok({ proof: result.proof, authz });
  },
);
