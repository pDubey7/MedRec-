import { grantConsent, grantConsentSchema, listConsents } from "@/lib/consent";
import { consentChangeAudit } from "@/lib/http/grant-audit";
import { guard } from "@/lib/http/guard";
import {
  badRequest,
  created,
  error,
  forbidden,
  ok,
  validationFailed,
} from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * /api/patients/:patientId/consents — the patient's own consents.
 *
 * Both handlers: MFA session required, the consent-management policy (the
 * patient themselves, purpose PATIENT_ACCESS), every request audited.
 */

const resource = ({ params }: { params: { patientId: string } }) => ({
  type: "Consent" as const,
  patientId: params.patientId,
});

/**
 * POST — grant a consent.
 *
 * Body (strict): { grantee: {userId} | {organizationId}, purposes[],
 * recordTypes[], validFrom?, validUntil }. Purposes are TREATMENT, PAYMENT,
 * OPERATIONS; validUntil is required and exclusive.
 *
 * CONSENT_GRANT SUCCESS is written in the same transaction as the INSERT.
 * A failed audit write -> 503 and no consent exists.
 */
export const POST = guard<{ patientId: string }>(
  {
    requireMfa: true,
    audit: { action: "CONSENT_GRANT", successResult: "SUCCESS" },
    authorize: { action: "create", purpose: "PATIENT_ACCESS", resource },
  },
  async ({ request, params, principal, audit }) => {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return badRequest("Request body must be valid JSON");
    }

    const parsed = grantConsentSchema.safeParse(body);
    if (!parsed.success) {
      return validationFailed(parsed.error.issues);
    }

    const result = await grantConsent({
      patientUserId: principal.id,
      patientId: params.patientId,
      input: parsed.data,
      audit: consentChangeAudit("CONSENT_GRANT", principal, audit),
    });

    if (!result.ok) {
      if (result.reason === "NOT_OWN_RECORD") return forbidden();
      if (result.reason === "GRANTEE_NOT_ELIGIBLE") {
        return error(422, "GRANTEE_NOT_ELIGIBLE", "The grantee must be a clinician in an organisation, or an organisation");
      }
      return error(422, "INVALID_WINDOW", "validUntil must be in the future");
    }

    audit.markCommitted();
    return created({ consent: result.consent });
  },
);

/** GET — list the patient's consents with their status as of now. */
export const GET = guard<{ patientId: string }>(
  {
    requireMfa: true,
    audit: { action: "CONSENT_LIST" },
    authorize: { action: "list", purpose: "PATIENT_ACCESS", resource },
  },
  async ({ params }) => ok({ consents: await listConsents(params.patientId) }),
);
