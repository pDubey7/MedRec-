import { cookies } from "next/headers";

import {
  ANONYMOUS_ACTOR,
  AUDIT_POLICIES,
  AUDIT_REASONS,
  actorOf,
  recordAuditEvent,
} from "@/lib/audit";
import {
  clearedSessionCookie,
  loadPrincipal,
  readSessionToken,
  SESSION_COOKIE_NAME,
} from "@/lib/auth";
import { auditUnavailable, noContent } from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * POST /api/auth/logout
 *
 * Clears the session cookie. Sessions are stateless and short-lived, so there
 * is nothing server-side to tear down; a revocation list keyed on the token
 * `jti` is the natural extension if immediate global logout is needed.
 *
 * Audit: one LOGOUT event per call. SUCCESS with the session's user when a
 * valid session was presented; otherwise FAILURE by an anonymous actor
 * (unattributed store). The cookie is cleared in either case, even if the
 * audit write fails: ending a session is the safe direction. A failed audit
 * write still fails the request (503).
 */
export async function POST() {
  const jar = await cookies();
  const token = jar.get(SESSION_COOKIE_NAME)?.value;
  const claims = token ? await readSessionToken(token) : null;
  const principal = claims
    ? await loadPrincipal({ userId: claims.sub, mfaSatisfied: claims.amr.includes("otp") })
    : null;

  jar.set(clearedSessionCookie());

  try {
    await recordAuditEvent({
      ...(principal ? actorOf(principal) : ANONYMOUS_ACTOR),
      action: "LOGOUT",
      targetType: principal ? "User" : null,
      targetId: principal?.id ?? null,
      result: principal ? "SUCCESS" : "FAILURE",
      policy: AUDIT_POLICIES.AUTHENTICATION,
      reason: principal ? AUDIT_REASONS.SESSION_ENDED : AUDIT_REASONS.NO_SESSION,
    });
  } catch (error) {
    console.error("[audit] logout event could not be written", error);
    const response = auditUnavailable();
    response.cookies.set(clearedSessionCookie());
    return response;
  }

  return noContent();
}
