import { cookies } from "next/headers";
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

import {
  loadPrincipal,
  readSessionToken,
  SESSION_COOKIE_NAME,
  type Principal,
} from "@/lib/auth";
import {
  evaluate,
  resolveRelationship,
  type Action,
  type AuthzResult,
  type Purpose,
  type Resource,
} from "@/lib/authz";

import { forbidden, serverError, unauthorized } from "./responses";

/**
 * The single door into every protected route handler.
 *
 * It runs the two concerns strictly in order and keeps them separate:
 *
 *   1. **Authentication** (`lib/auth`) — verify the session cookie, then
 *      re-read the principal from the database so a revoked or re-roled user
 *      loses access immediately rather than at token expiry.
 *   2. **Authorisation** (`lib/authz`) — resolve the caller's relationship to
 *      the resource from the database, then ask the ABAC evaluator.
 *
 * A handler only ever runs once both have passed, so it can treat its
 * `principal` as fully vetted for the declared action and purpose.
 */

export interface GuardedContext<TParams> {
  request: NextRequest;
  params: TParams;
  principal: Principal;
  /** The decision that admitted this request, for the audit trail. */
  authz: AuthzResult;
}

export type GuardedHandler<TParams> = (
  context: GuardedContext<TParams>,
) => Promise<NextResponse> | NextResponse;

interface AuthorizeSpec<TParams> {
  action: Action;
  /**
   * Describes the target of the request. Resolved per-request so it can depend
   * on route params — e.g. the patient id in the URL.
   */
  resource: (input: {
    params: TParams;
    request: NextRequest;
    principal: Principal;
  }) => Resource | Promise<Resource>;
  /**
   * Purpose-of-use. Either fixed for the route, or read from the request
   * (typically an `X-Purpose-Of-Use` header) so the same endpoint can be
   * exercised under different purposes and audited accordingly.
   */
  purpose: Purpose | ((request: NextRequest) => Purpose | null);
}

export interface GuardOptions<TParams> {
  /** Require that the session was established with a second factor. */
  requireMfa?: boolean;
  /** Omit to require authentication only, with no resource-level check. */
  authorize?: AuthorizeSpec<TParams>;
}

/**
 * Next.js passes route params as a promise in the App Router; the guard awaits
 * them so handlers receive plain objects.
 */
type RouteContext<TParams> = { params: Promise<TParams> };

export function guard<TParams = Record<string, string>>(
  options: GuardOptions<TParams>,
  handler: GuardedHandler<TParams>,
) {
  return async (
    request: NextRequest,
    routeContext?: RouteContext<TParams>,
  ): Promise<NextResponse> => {
    // ---- 1. Authentication --------------------------------------------
    const token = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
    if (!token) {
      return unauthorized();
    }

    const claims = await readSessionToken(token);
    if (!claims) {
      return unauthorized("INVALID_SESSION", "Session is invalid or expired");
    }

    const mfaSatisfied = claims.amr.includes("otp");
    const principal = await loadPrincipal({
      userId: claims.sub,
      mfaSatisfied,
    });

    if (!principal) {
      return unauthorized("INVALID_SESSION", "Session is invalid or expired");
    }

    if (options.requireMfa && !mfaSatisfied) {
      return unauthorized(
        "MFA_REQUIRED",
        "This action requires a session established with multi-factor authentication",
      );
    }

    const params = ((await routeContext?.params) ?? {}) as TParams;

    // ---- 2. Authorisation ---------------------------------------------
    let authz: AuthzResult = {
      decision: "ALLOW",
      policy: "authenticated-only",
      reason: "Route requires authentication but declares no resource policy.",
    };

    if (options.authorize) {
      const { action, resource: resolveResource, purpose } = options.authorize;

      const purposeOfUse =
        typeof purpose === "function" ? purpose(request) : purpose;

      if (!purposeOfUse) {
        return forbidden("A valid purpose-of-use must be declared");
      }

      let resource: Resource;
      try {
        resource = await resolveResource({ params, request, principal });
      } catch {
        return serverError();
      }

      const relationship = await resolveRelationship(
        {
          id: principal.id,
          role: principal.role,
          organizationId: principal.organizationId,
        },
        resource.patientId,
      );

      authz = evaluate({
        user: {
          id: principal.id,
          role: principal.role,
          organizationId: principal.organizationId,
        },
        action,
        resource,
        purpose: purposeOfUse,
        relationship,
      });

      if (authz.decision === "DENY") {
        // The specific policy reason is recorded for audit but withheld from
        // the caller, so a denial does not confirm a record exists.
        console.warn(
          `[authz] DENY user=${principal.id} action=${action} ` +
            `resource=${resource.type}${resource.id ? `:${resource.id}` : ""} ` +
            `purpose=${purposeOfUse} policy=${authz.policy} reason=${authz.reason}`,
        );
        return forbidden();
      }
    }

    // ---- 3. Handler ----------------------------------------------------
    return handler({ request, params, principal, authz });
  };
}

/** Reads purpose-of-use from the `X-Purpose-Of-Use` header. */
export function purposeFromHeader(request: NextRequest): Purpose | null {
  const raw = request.headers.get("x-purpose-of-use")?.toUpperCase();
  const allowed: ReadonlyArray<Purpose> = [
    "TREATMENT",
    "PAYMENT",
    "OPERATIONS",
    "RESEARCH",
    "PATIENT_ACCESS",
    "EMERGENCY",
  ];
  return allowed.find((purpose) => purpose === raw) ?? null;
}
