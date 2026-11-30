import { cookies } from "next/headers";

import { actorOf, AUDIT_POLICIES, AUDIT_REASONS, recordAuditEvent } from "@/lib/audit";
import {
  isFreshlyReauthenticated,
  readSessionToken,
  SESSION_COOKIE_NAME,
  type Principal,
} from "@/lib/auth";
import { requestBreakGlass, requestBreakGlassSchema } from "@/lib/break-glass";
import { now } from "@/lib/clock";
import { breakGlassGrantAudit } from "@/lib/http/grant-audit";
import { guard, type RequestAudit } from "@/lib/http/guard";
import {
  badRequest,
  created,
  error,
  forbidden,
  validationFailed,
} from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * POST /api/break-glass  { patientId, reasonCategory, justification }
 *
 * Opens an emergency grant for the calling DOCTOR on ONE patient, for a fixed
 * 30 minutes. Gates, in order:
 *
 *   1. guard: a session established WITH MFA (requireMfa),
 *   2. guard: break-glass policy - role DOCTOR, in an organisation, purpose
 *      EMERGENCY, one named patient. A lab tech or patient is refused by the
 *      RBAC ceiling before the policy is even consulted,
 *   3. handler: a FRESH re-authentication - the session's reauthAt claim (set
 *      only by POST /api/auth/reauthenticate after password + TOTP) is at
 *      most 5 minutes old. Checked BEFORE the body is parsed, so a stale
 *      session's justification is never processed. Refusal: 401
 *      REAUTH_REQUIRED with its own DENY event (policy break-glass),
 *   4. body validation (strict Zod).
 *
 * The grant row and its BREAK_GLASS_GRANT event (category + justification
 * hash, never the justification) commit in ONE transaction; a failed audit
 * write -> 503 and no grant exists. The response never echoes the
 * justification.
 */

async function refuseStaleReauth(principal: Principal, audit: RequestAudit) {
  // The handler writes this event itself so it can carry the real reason;
  // if it cannot be written this throws and the guard answers 503.
  await recordAuditEvent({
    ...actorOf(principal),
    action: "BREAK_GLASS_GRANT",
    targetType: "BreakGlassGrant",
    targetOrganizationId: principal.organizationId,
    result: "DENY",
    purpose: "EMERGENCY",
    policy: AUDIT_POLICIES.BREAK_GLASS,
    reason: AUDIT_REASONS.REAUTH_REQUIRED,
  });
  audit.markCommitted();
  return error(
    401,
    "REAUTH_REQUIRED",
    "Re-enter your password and authenticator code (POST /api/auth/reauthenticate) within 5 minutes of breaking the glass",
  );
}

export const POST = guard(
  {
    requireMfa: true,
    audit: { action: "BREAK_GLASS_GRANT", successResult: "SUCCESS" },
    authorize: {
      action: "create",
      purpose: "EMERGENCY",
      resource: async ({ request, principal }) => {
        let patientId: string | undefined;
        try {
          const body: unknown = await request.clone().json();
          const candidate = (body as { patientId?: unknown }).patientId;
          if (typeof candidate === "string") patientId = candidate;
        } catch {
          // Malformed JSON: no patient, so the policy denies.
        }
        return {
          type: "BreakGlassGrant" as const,
          organizationId: principal.organizationId,
          ...(patientId === undefined ? {} : { patientId }),
        };
      },
    },
  },
  async ({ request, principal, audit }) => {
    // ---- Fresh re-authentication (authn; lib/auth decides freshness) ----
    const token = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
    const claims = token ? await readSessionToken(token) : null;
    if (
      !claims ||
      claims.sub !== principal.id ||
      claims.reauthAt === undefined ||
      !isFreshlyReauthenticated(claims, now())
    ) {
      return refuseStaleReauth(principal, audit);
    }

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return badRequest("Request body must be valid JSON");
    }
    const parsed = requestBreakGlassSchema.safeParse(body);
    if (!parsed.success) {
      // Issues name fields and constraints only, never the submitted text.
      return validationFailed(parsed.error.issues);
    }

    const result = await requestBreakGlass({
      doctor: principal,
      patientId: parsed.data.patientId,
      reasonCategory: parsed.data.reasonCategory,
      justification: parsed.data.justification,
      reauthenticatedAt: new Date(claims.reauthAt),
      audit: breakGlassGrantAudit(principal, audit),
    });

    if (!result.ok) {
      if (result.reason === "REAUTH_STALE") return refuseStaleReauth(principal, audit);
      // A missing patient and a refused one look the same.
      return forbidden();
    }

    audit.markCommitted();
    console.warn(
      `[break-glass] GRANT OPENED grant=${result.grant.id} doctor=${principal.id} ` +
        `category=${result.grant.reasonCategory} expires=${result.grant.expiresAt.toISOString()}`,
    );
    return created({ grant: result.grant });
  },
);
