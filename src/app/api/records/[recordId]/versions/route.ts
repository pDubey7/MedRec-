import { prisma } from "@/lib/db";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { forbidden, ok } from "@/lib/http/responses";
import { listVersions, RecordError } from "@/lib/records";

export const runtime = "nodejs";

/**
 * GET /api/records/:recordId/versions — the full amendment history.
 *
 * Metadata only: no payload is decrypted, so the history of a record is
 * visible without disclosing any clinical content. That separation is what
 * makes an amendment trail auditable without widening data access.
 */
export const GET = guard<{ recordId: string }>(
  {
    audit: { action: "RECORD_VERSIONS_LIST" },
    authorize: {
      action: "list",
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
    try {
      return ok({ versions: await listVersions(params.recordId), authz });
    } catch (error) {
      if (error instanceof RecordError) return forbidden();
      throw error;
    }
  },
);
