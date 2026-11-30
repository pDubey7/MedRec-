import { revokeConsent, revokeConsentSchema } from "@/lib/consent";
import { consentChangeAudit } from "@/lib/http/grant-audit";
import { guard } from "@/lib/http/guard";
import { badRequest, conflict, notFound, ok, validationFailed } from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * POST /api/patients/:patientId/consents/:consentId/revoke
 *
 * Ends a consent by INSERTing its revocation row (the grant itself is never
 * touched). Effective for the very next access decision: every decision
 * reads revocations fresh, at READ COMMITTED.
 *
 * CONSENT_REVOKE SUCCESS is written in the same transaction as the INSERT.
 * A failed audit write -> 503 and the consent stays in force (fail-closed
 * for the audit trail: a revocation never takes effect unrecorded).
 *
 * Body: empty, or {} (strict).
 */
export const POST = guard<{ patientId: string; consentId: string }>(
  {
    requireMfa: true,
    audit: { action: "CONSENT_REVOKE", successResult: "SUCCESS" },
    authorize: {
      action: "revoke",
      purpose: "PATIENT_ACCESS",
      resource: ({ params }) => ({
        type: "Consent",
        id: params.consentId,
        patientId: params.patientId,
      }),
    },
  },
  async ({ request, params, principal, audit }) => {
    const text = await request.text();
    let body: unknown = {};
    if (text.trim() !== "") {
      try {
        body = JSON.parse(text);
      } catch {
        return badRequest("Request body must be valid JSON");
      }
    }
    const parsed = revokeConsentSchema.safeParse(body);
    if (!parsed.success) return validationFailed(parsed.error.issues);

    const result = await revokeConsent({
      patientUserId: principal.id,
      patientId: params.patientId,
      consentId: params.consentId,
      audit: consentChangeAudit("CONSENT_REVOKE", principal, audit),
    });

    if (!result.ok) {
      if (result.reason === "ALREADY_REVOKED") {
        return conflict("ALREADY_REVOKED", "This consent has already been revoked");
      }
      return notFound("Consent not found");
    }

    audit.markCommitted();
    return ok({ consent: result.consent });
  },
);
