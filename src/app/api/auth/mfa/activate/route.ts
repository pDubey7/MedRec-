import { activateMfa, mfaActivateSchema } from "@/lib/auth";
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
 */
export const POST = guard(
  { audit: { action: "MFA_ACTIVATE", successResult: "SUCCESS" } },
  async ({ request, principal }) => {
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

  const result = await activateMfa(principal.id, parsed.data.totp);

  if (!result.ok) {
    if (result.reason === "NOT_ENROLLING") {
      return conflict(
        "NOT_ENROLLING",
        "Start enrolment at /api/auth/mfa/enroll before activating",
      );
    }
    return unauthorized("INVALID_MFA_TOKEN", "That authenticator code is not valid");
  }

  return ok({ mfaEnabled: true });
  },
);
