import { activateMfa, mfaActivateSchema } from "@/lib/auth";
import { accountChangeAudit } from "@/lib/http/account-audit";
import { guard } from "@/lib/http/guard";
import {
  badRequest,
  conflict,
  ok,
  unauthorized,
  validationFailed,
} from "@/lib/http/responses";

/**
 * POST /api/auth/mfa/activate
 *
 * Completes enrolment by proving possession of the authenticator. From here on
 * the account cannot log in with a password alone.
 *
 * Audit: the MFA_ACTIVATE SUCCESS event is written in the SAME transaction as
 * the activation. If it cannot be written, MFA stays un-enforced, the time
 * step stays unburned and the guard answers 503; retrying with the same code
 * succeeds. Refusals and failures are still recorded by the guard.
 */
export const POST = guard(
  { audit: { action: "MFA_ACTIVATE", successResult: "SUCCESS" } },
  async ({ request, principal, audit }) => {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return badRequest("Request body must be valid JSON");
  }

  const parsed = mfaActivateSchema.safeParse(body);
  if (!parsed.success) {
    return validationFailed(parsed.error.issues);
  }

  // Throws AuditWriteError (-> 503 from the guard) with nothing committed.
  const result = await activateMfa(
    principal.id,
    parsed.data.totp,
    accountChangeAudit("MFA_ACTIVATE", audit),
  );

  if (!result.ok) {
    if (result.reason === "NOT_ENROLLING") {
      return conflict(
        "NOT_ENROLLING",
        "Start enrolment at /api/auth/mfa/enroll before activating",
      );
    }
    return unauthorized("INVALID_MFA_TOKEN", "That authenticator code is not valid");
  }

  // The activation and its event have committed together.
  audit.markCommitted();

  return ok({ mfaEnabled: true });
  },
);
