import { cookies } from "next/headers";
import type { NextRequest } from "next/server";

import { issueSessionToken, login, loginSchema, sessionCookie } from "@/lib/auth";
import {
  badRequest,
  ok,
  serverError,
  unauthorized,
  validationFailed,
} from "@/lib/http/responses";

/**
 * POST /api/auth/login
 *
 * Single endpoint, two legs. Post email + password; if the account has MFA the
 * response is 401 MFA_REQUIRED, and the client re-posts the same credentials
 * together with a `totp` code. No session cookie is issued until every factor
 * the account requires has been satisfied.
 */
export async function POST(request: NextRequest) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return badRequest("Request body must be valid JSON");
  }

  const parsed = loginSchema.safeParse(body);
  if (!parsed.success) {
    return validationFailed(parsed.error.issues);
  }

  const result = await login(parsed.data);

  if (!result.ok) {
    switch (result.reason) {
      case "MFA_REQUIRED":
        return unauthorized(
          "MFA_REQUIRED",
          "This account requires an authenticator code",
        );
      case "INVALID_MFA_TOKEN":
        return unauthorized("INVALID_MFA_TOKEN", "That authenticator code is not valid");
      case "INVALID_CREDENTIALS":
        // Deliberately identical for an unknown email and a wrong password.
        return unauthorized("INVALID_CREDENTIALS", "Invalid email or password");
      default:
        return serverError();
    }
  }

  const { principal } = result;

  const token = await issueSessionToken({
    userId: principal.id,
    role: principal.role,
    organizationId: principal.organizationId,
    mfaSatisfied: principal.mfaSatisfied,
  });

  (await cookies()).set(sessionCookie(token));

  return ok({
    id: principal.id,
    email: principal.email,
    role: principal.role,
    organizationId: principal.organizationId,
    mfaEnabled: principal.mfaEnabled,
  });
}
