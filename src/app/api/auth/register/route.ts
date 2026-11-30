import { cookies } from "next/headers";
import type { NextRequest } from "next/server";

import {
  actorOf,
  AUDIT_POLICIES,
  AUDIT_REASONS,
  AuditWriteError,
  auditInTransaction,
} from "@/lib/audit";
import {
  issueSessionToken,
  register,
  registerSchema,
  sessionCookie,
  type AccountAuditHook,
} from "@/lib/auth";
import {
  auditUnavailable,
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
 *
 * Audit: one ACCOUNT_REGISTER SUCCESS event, written in the SAME transaction
 * as the user INSERT, so an account cannot exist without it. The new account
 * is both actor (self-service) and target; the event joins its
 * organisation's chain, or the unattributed store for an org-less account (a
 * patient). The email address is never logged: the event has no field for
 * it. If the event cannot be written the INSERT rolls back, the caller gets
 * 503 with no cookie, and a retry registers normally.
 *
 * Only successful creation is audited. Refusals (409 EMAIL_TAKEN, 400, 422)
 * create nothing and are not logged.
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

  const accountCreated: AccountAuditHook = auditInTransaction(
    (account: Parameters<AccountAuditHook["write"]>[1]) => ({
      ...actorOf(account),
      action: "ACCOUNT_REGISTER",
      targetType: "User",
      targetId: account.id,
      targetOrganizationId: account.organizationId,
      result: "SUCCESS",
      policy: AUDIT_POLICIES.REGISTRATION,
      reason: AUDIT_REASONS.ACCOUNT_REGISTERED,
    }),
  );

  let result;
  try {
    result = await register(parsed.data, accountCreated);
  } catch (error) {
    if (error instanceof AuditWriteError) {
      // FAIL-CLOSED: the INSERT rolled back with the event. No account, no cookie.
      console.error("[audit] registration event could not be written", error.cause ?? error);
      return auditUnavailable();
    }
    throw error;
  }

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
