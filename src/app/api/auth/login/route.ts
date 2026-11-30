import { cookies } from "next/headers";
import type { NextRequest } from "next/server";

import type { AuditAction, AuditResult } from "@/generated/prisma/enums";
import {
  ANONYMOUS_ACTOR,
  AUDIT_POLICIES,
  AUDIT_REASONS,
  actorOf,
  equaliseSigningWork,
  recordAuditEvent,
  type AuditActor,
} from "@/lib/audit";
import { issueSessionToken, login, loginSchema, sessionCookie } from "@/lib/auth";
import {
  auditUnavailable,
  badRequest,
  ok,
  serverError,
  unauthorized,
  validationFailed,
} from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * POST /api/auth/login
 *
 * Single endpoint, two legs. Post email + password; if the account has MFA the
 * response is 401 MFA_REQUIRED, and the client re-posts the same credentials
 * together with a `totp` code. No session cookie is issued until every factor
 * the account requires has been satisfied.
 *
 * Audit: every attempt that reaches `login()` writes exactly one event, BEFORE
 * the response (and, on success, before the session cookie is issued):
 *
 *   success             LOGIN      SUCCESS
 *   wrong password      LOGIN      FAILURE  (actor = the account CLAIMED)
 *   unknown email       LOGIN      FAILURE  (no account, no org -> unattributed store)
 *   MFA code missing    LOGIN      FAILURE  (password ok, second factor pending)
 *   MFA code wrong      LOGIN_MFA  FAILURE
 *
 * The email address itself is never logged. The HTTP response for an unknown
 * email and a wrong password stays identical. If the audit write fails the
 * request fails with 503 and no cookie is set.
 *
 * Timing: an unknown email still burns one Argon2 hash (dummyVerify in
 * lib/auth), and its unattributed audit event is followed by one dummy KMS
 * sign (equaliseSigningWork), so it performs the same CPU-bound operations as
 * a wrong password on an org account (one Argon2, one Ed25519 sign). The
 * chained write still makes a few more database round trips (head lock, key
 * lookup, head advance); see README "Known limits".
 *
 * Malformed bodies (400/422) are rejected before any authentication decision
 * and are not audited.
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

  /** Writes the event; false (never throws) if it could not be written. */
  const audit = async (
    actor: AuditActor,
    action: AuditAction,
    outcome: AuditResult,
    reason: string,
  ): Promise<boolean> => {
    try {
      const written = await recordAuditEvent({
        ...actor,
        action,
        targetType: actor.actorUserId ? "User" : null,
        targetId: actor.actorUserId,
        result: outcome,
        policy: AUDIT_POLICIES.AUTHENTICATION,
        reason,
      });
      // An unattributed event (unknown email; a patient, who has no org) is
      // not signed. Do the equivalent dummy KMS sign so every login outcome
      // performs exactly one signing step. See the timing note above.
      if (written.kind === "UNATTRIBUTED") await equaliseSigningWork();
      return true;
    } catch (error) {
      console.error("[audit] login event could not be written", error);
      return false;
    }
  };

  if (!result.ok) {
    const actor = result.subject ? actorOf(result.subject) : ANONYMOUS_ACTOR;
    switch (result.reason) {
      case "MFA_REQUIRED":
        if (!(await audit(actor, "LOGIN", "FAILURE", AUDIT_REASONS.MFA_REQUIRED))) {
          return auditUnavailable();
        }
        return unauthorized(
          "MFA_REQUIRED",
          "This account requires an authenticator code",
        );
      case "INVALID_MFA_TOKEN":
        if (!(await audit(actor, "LOGIN_MFA", "FAILURE", AUDIT_REASONS.INVALID_MFA_TOKEN))) {
          return auditUnavailable();
        }
        return unauthorized("INVALID_MFA_TOKEN", "That authenticator code is not valid");
      case "INVALID_CREDENTIALS":
        if (!(await audit(actor, "LOGIN", "FAILURE", AUDIT_REASONS.INVALID_CREDENTIALS))) {
          return auditUnavailable();
        }
        // Deliberately identical for an unknown email and a wrong password.
        return unauthorized("INVALID_CREDENTIALS", "Invalid email or password");
      default:
        return serverError();
    }
  }

  const { principal } = result;

  // FAIL-CLOSED: the LOGIN event commits before a session exists.
  const written = await audit(
    actorOf(principal),
    "LOGIN",
    "SUCCESS",
    principal.mfaSatisfied
      ? AUDIT_REASONS.PASSWORD_AND_TOTP_VERIFIED
      : AUDIT_REASONS.PASSWORD_VERIFIED,
  );
  if (!written) return auditUnavailable();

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
