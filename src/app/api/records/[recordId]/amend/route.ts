import { guard, purposeFromHeader } from "@/lib/http/guard";
import {
  badRequest,
  conflict,
  created,
  forbidden,
  validationFailed,
} from "@/lib/http/responses";
import {
  amendRecord,
  amendRecordSchema,
  RecordError,
  type RecordActor,
} from "@/lib/records";
import { prisma } from "@/lib/db";

export const runtime = "nodejs";

/**
 * POST /api/records/:recordId/amend — supersede a record with a new version.
 *
 * Note the shape: this is a POST that CREATES, and it returns 201 with a new
 * id. There is deliberately no PUT or PATCH on the record resource, because
 * there is no operation those verbs could map to — nothing in the system can
 * modify a stored record.
 *
 * Authorised as `update` rather than `create`: although the write is an
 * insert, the caller is altering the clinical picture of an existing record,
 * and that is the more conservative permission to require.
 */
export const POST = guard<{ recordId: string }>(
  {
    audit: { action: "RECORD_AMEND", successResult: "SUCCESS" },
    authorize: {
      action: "update",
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
  async ({ request, params, principal, authz, audit }) => {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return badRequest("Request body must be valid JSON");
    }

    const parsed = amendRecordSchema.safeParse(body);
    if (!parsed.success) {
      return validationFailed(parsed.error.issues);
    }

    const actor: RecordActor = {
      id: principal.id,
      role: principal.role,
      organizationId: principal.organizationId,
    };

    try {
      const record = await amendRecord({
        actor,
        recordId: params.recordId,
        payload: parsed.data.payload,
        // Written inside the amendment's own transaction.
        audit,
      });

      return created({ record, authz, supersedes: params.recordId });
    } catch (error) {
      if (error instanceof RecordError) {
        if (error.code === "RECORD_NOT_FOUND") return forbidden();
        if (error.code === "NOT_LATEST_VERSION") {
          return conflict("NOT_LATEST_VERSION", error.message);
        }
        return badRequest(error.message);
      }
      throw error;
    }
  },
);
