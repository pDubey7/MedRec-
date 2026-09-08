import { cookies } from "next/headers";
import type { NextRequest } from "next/server";

import { issueSessionToken, register, registerSchema, sessionCookie } from "@/lib/auth";
import {
  badRequest,
  conflict,
  created,
  serverError,
  validationFailed,
} from "@/lib/http/responses";

/**
 * POST /api/auth/register
 *
 * Creates an account and starts a password-only session. MFA is enrolled
 * separately, via /api/auth/mfa/enroll, once the user is signed in.
 */
export async function POST(request: NextRequest) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return badRequest("Request body must be valid JSON");
  }

  const parsed = registerSchema.safeParse(body);
  if (!parsed.success) {
    return validationFailed(parsed.error.issues);
  }

  const result = await register(parsed.data);

  if (!result.ok) {
    switch (result.reason) {
      case "EMAIL_TAKEN":
        return conflict("EMAIL_TAKEN", "An account with that email already exists");
      case "UNKNOWN_ORGANIZATION":
        return badRequest("The specified organization does not exist");
      default:
        return serverError();
    }
  }

  const { principal } = result;

  const token = await issueSessionToken({
    userId: principal.id,
    role: principal.role,
    organizationId: principal.organizationId,
    mfaSatisfied: false,
  });

  (await cookies()).set(sessionCookie(token));

  return created({
    id: principal.id,
    email: principal.email,
    role: principal.role,
    organizationId: principal.organizationId,
    mfaEnabled: principal.mfaEnabled,
  });
}
