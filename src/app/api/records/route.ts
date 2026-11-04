import {
  createRecord,
  createRecordSchema,
  RecordError,
  type RecordActor,
} from "@/lib/records";
import { prisma } from "@/lib/db";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import {
  badRequest,
  created,
  forbidden,
  ok,
  validationFailed,
} from "@/lib/http/responses";

/**
 * Node runtime, explicitly. These handlers reach lib/crypto, which uses
 * node:crypto and must never be pulled into the Edge middleware bundle.
 */
export const runtime = "nodejs";

/**
 * POST /api/records — write version 1 of a new record.
 *
 * Two-stage authorisation, as everywhere else: `guard()` runs authentication
 * then ABAC before the handler body executes, and the service re-checks at the
 * point of disclosure.
 */
export const POST = guard(
  {
    audit: { action: "RECORD_CREATE", successResult: "SUCCESS" },
    authorize: {
      action: "create",
      purpose: purposeFromHeader,
      // The patient is named in the body, so it is read here to give the
      // policy a real subject rather than a wildcard.
      resource: async ({ request }) => {
        const cloned = request.clone();
        let patientId: string | undefined;
        try {
          const body: unknown = await cloned.json();
          const candidate = (body as { patientId?: unknown }).patientId;
          if (typeof candidate === "string") patientId = candidate;
        } catch {
          // Malformed JSON is rejected in the handler; leaving patientId
          // undefined here means the policy denies rather than throws.
        }
        return {
          type: "MedicalRecord" as const,
          ...(patientId === undefined ? {} : { patientId }),
        };
      },
    },
  },
  async ({ request, principal, authz, audit }) => {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return badRequest("Request body must be valid JSON");
    }

    const parsed = createRecordSchema.safeParse(body);
    if (!parsed.success) {
      return validationFailed(parsed.error.issues);
    }

    const actor: RecordActor = {
      id: principal.id,
      role: principal.role,
      organizationId: principal.organizationId,
    };

    try {
      const record = await createRecord({
        actor,
        patientId: parsed.data.patientId,
        recordType: parsed.data.recordType,
        payload: parsed.data.payload,
        // The RECORD_CREATE event is written inside the record's own
        // transaction, carrying this request's purpose and policy decision.
        audit,
      });

      return created({ record, authz });
    } catch (error) {
      if (error instanceof RecordError) {
        if (error.code === "PATIENT_NOT_FOUND") {
          // Deliberately a 403, not a 404: a missing patient and an
          // unauthorised one must look the same to the caller.
          return forbidden();
        }
        return badRequest(error.message);
      }
      throw error;
    }
  },
);

/**
 * GET /api/records?patientId=… — metadata only.
 *
 * Returns no ciphertext and no payload, so it needs no decryption. This is
 * exactly what the plaintext routing columns are for.
 */
export const GET = guard(
  {
    audit: { action: "RECORD_LIST" },
    authorize: {
      action: "list",
      purpose: purposeFromHeader,
      resource: ({ request }) => {
        const patientId =
          new URL(request.url).searchParams.get("patientId") ?? undefined;
        return {
          type: "MedicalRecord" as const,
          ...(patientId === undefined ? {} : { patientId }),
        };
      },
    },
  },
  async ({ request, authz }) => {
    const patientId = new URL(request.url).searchParams.get("patientId");
    if (!patientId) {
      return badRequest("A patientId query parameter is required");
    }

    const records = await prisma.medicalRecord.findMany({
      where: { patientId },
      select: {
        id: true,
        patientId: true,
        version: true,
        recordType: true,
        contentHash: true,
        previousVersionId: true,
        timestamp: true,
        doctorId: true,
      },
      orderBy: [{ timestamp: "asc" }],
    });

    return ok({ records, authz });
  },
);
