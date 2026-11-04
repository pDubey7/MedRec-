import { verifyStoredRecordSignature } from "@/lib/chain";
import { prisma } from "@/lib/db";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { forbidden, ok } from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * GET /api/records/:recordId/signature — verify one record's org signature.
 *
 * Gated exactly like the versions endpoint: the caller must be allowed to
 * read this record under the declared purpose. No ciphertext is decrypted.
 * The signature is checked over a hash recomputed from the row, with the
 * organisation's public key.
 *
 * The answer is a bare `valid` boolean with no failure reason (invariant 3).
 * A record that does not exist gets the same flat 403 as one that is off
 * limits.
 */
export const GET = guard<{ recordId: string }>(
  {
    audit: { action: "RECORD_SIGNATURE_VERIFY" },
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
    const result = await verifyStoredRecordSignature(params.recordId);
    if (!result.found) return forbidden();

    return ok({ recordId: params.recordId, valid: result.valid, authz });
  },
);
