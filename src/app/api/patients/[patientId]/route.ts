import { prisma } from "@/lib/db";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { notFound, ok } from "@/lib/http/responses";

/**
 * GET /api/patients/:patientId
 *
 * The first route to exercise the full chain, and the clearest illustration of
 * why RBAC alone is not enough:
 *
 *   - A doctor with an active care relationship, sending
 *     `X-Purpose-Of-Use: TREATMENT`, is allowed.
 *   - The same doctor, on a patient who is not theirs, is refused — the role
 *     is identical, only the relationship differs.
 *   - The same doctor, on their own patient, under `RESEARCH`, is refused.
 *   - The patient themselves, under `PATIENT_ACCESS`, is allowed.
 *
 * Note the ordering: authorisation runs before the record is fetched, so a
 * denial cannot be used to probe whether a patient exists.
 */
export const GET = guard<{ patientId: string }>(
  {
    audit: { action: "PATIENT_PROFILE_READ" },
    authorize: {
      action: "read",
      purpose: purposeFromHeader,
      resource: ({ params }) => ({
        type: "PatientProfile",
        id: params.patientId,
        patientId: params.patientId,
      }),
    },
  },
  async ({ params, authz }) => {
    const patient = await prisma.patientProfile.findUnique({
      where: { id: params.patientId },
      select: {
        id: true,
        mrn: true,
        givenName: true,
        familyName: true,
        dateOfBirth: true,
        createdAt: true,
      },
    });

    if (!patient) {
      return notFound("Patient not found");
    }

    return ok({
      patient,
      // Surfaced so the decision is visible while developing; in production
      // this belongs in the audit log rather than the response body.
      accessGrantedBy: { policy: authz.policy, reason: authz.reason },
    });
  },
);
