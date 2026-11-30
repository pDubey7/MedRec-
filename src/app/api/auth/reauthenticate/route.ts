import { cookies } from "next/headers";

import { AUDIT_REASONS } from "@/lib/audit";
import {
  issueSessionToken,
  reauthenticate,
  reauthenticateSchema,
  sessionCookie,
} from "@/lib/auth";
import { now } from "@/lib/clock";
import { accountChangeAudit } from "@/lib/http/account-audit";
import { guard } from "@/lib/http/guard";
import {
  badRequest,
  conflict,
  ok,
  unauthorized,
  validationFailed,
} from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * POST /api/auth/reauthenticate  { password, totp }
 *
 * Step-up authentication: an already MFA-authenticated user re-enters BOTH
 * factors. On success the session cookie is re-issued with a `reauthAt`
 * claim, which POST /api/break-glass requires to be at most 5 minutes old.
 *
 * This is authentication only (lib/auth); it grants no access by itself.
 *
 * Audit: REAUTHENTICATE SUCCESS is written in the SAME transaction as the
 * TOTP replay burn (AccountAuditHook), so a failed audit write burns nothing
 * and issues no fresher session. Wrong factors answer 401 and are recorded
 * by the guard as FAILURE.
 */
export const POST = guard(
  { requireMfa: true, audit: { action: "REAUTHENTICATE", successResult: "SUCCESS" } },
  async ({ request, principal, audit }) => {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return badRequest("Request body must be valid JSON");
    }

    const parsed = reauthenticateSchema.safeParse(body);
    if (!parsed.success) {
      return validationFailed(parsed.error.issues);
    }

    const result = await reauthenticate(
      principal.id,
      parsed.data,
      accountChangeAudit("REAUTHENTICATE", { ...audit, reason: AUDIT_REASONS.REAUTHENTICATED }),
    );

    if (!result.ok) {
      if (result.reason === "MFA_NOT_ENABLED") {
        return conflict("MFA_NOT_ENABLED", "Re-authentication requires an enrolled authenticator");
      }
      // One answer for a wrong password and a wrong code.
      return unauthorized("REAUTH_FAILED", "Password or authenticator code is not valid");
    }
    audit.markCommitted();

    const reauthenticatedAt = now();
    const token = await issueSessionToken({
      userId: principal.id,
      role: principal.role,
      organizationId: principal.organizationId,
      mfaSatisfied: true,
      reauthenticatedAt,
    });
    (await cookies()).set(sessionCookie(token));

    return ok({ reauthenticatedAt });
  },
);
