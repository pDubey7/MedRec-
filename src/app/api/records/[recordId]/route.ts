import { prisma } from "@/lib/db";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { forbidden, ok } from "@/lib/http/responses";
import { getRecord, RecordError, type RecordActor } from "@/lib/records";

export const runtime = "nodejs";

/**
 * GET /api/records/:recordId — the decrypting read.
 *
 * The resource resolver below reads only the record's plaintext routing
 * columns to tell the policy which patient is involved. No ciphertext is
 * touched until `guard()` has allowed the request, and `getRecord` evaluates
 * the same policy again immediately before decrypting.
 */
export const GET = guard<{ recordId: string }>(
  {
    audit: { action: "RECORD_READ" },
    authorize: {
      action: "read",
      purpose: purposeFromHeader,
      resource: async ({ params }) => {
        const record = await prisma.medicalRecord.findUnique({
          where: { id: params.recordId },
          select: { patientId: true, organizationId: true, recordType: true },
        });

        return {
          type: "MedicalRecord" as const,
          id: params.recordId,
          ...(record ? { patientId: record.patientId } : {}),
          ...(record ? { organizationId: record.organizationId } : {}),
          // Routing metadata; consent is scoped by record type.
          ...(record ? { recordType: record.recordType } : {}),
        };
      },
    },
  },
  async ({ params, principal, request, audit }) => {
    const purpose = purposeFromHeader(request);
    if (!purpose) {
      return forbidden("A valid purpose-of-use must be declared");
    }

    const actor: RecordActor = {
      id: principal.id,
      role: principal.role,
      organizationId: principal.organizationId,
    };

    try {
      const result = await getRecord({
        actor,
        recordId: params.recordId,
        purpose,
        // getRecord commits this request's RECORD_READ event (ALLOW or DENY)
        // before it decrypts anything. If that write fails it throws, the
        // guard answers 503, and no clinical data is returned.
        audit,
      });

      if (!result.allowed) {
        // Flat 403 whether the record is absent or merely off-limits.
        return forbidden();
      }

      return ok({
        record: result.record,
        payload: result.payload,
        authz: result.authz,
      });
    } catch (error) {
      if (error instanceof RecordError) {
        return forbidden();
      }
      // A row that fails its integrity checks (content hash, record hash or
      // signature) throws the same DecryptionError a failed decryption does.
      // Either way nothing was disclosed, the FAILURE/ALLOW event is already
      // committed, and the guard answers a flat 500.
      throw error;
    }
  },
);
