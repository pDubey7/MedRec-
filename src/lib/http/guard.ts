import { cookies } from "next/headers";
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

import type {
  AuditAction,
  AuditResult,
  AuditTargetType,
} from "@/generated/prisma/enums";
import {
  ANONYMOUS_ACTOR,
  AUDIT_POLICIES,
  AUDIT_REASONS,
  AuditWriteError,
  actorOf,
  recordAuditEvent,
  uuidOrNull,
  type AuditActor,
  type AuditEventInput,
  type ServiceAuditContext,
} from "@/lib/audit";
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

import {
  auditUnavailable,
  forbidden,
  serverError,
  unauthorized,
} from "./responses";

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
 *
 * ─── Audit (lib/audit) ────────────────────────────────────────────────────
 *
 * Every decision this guard makes, allow or deny, produces exactly ONE audit
 * event per request. The decision logic above is unchanged; the audit write
 * is added at each point where a decision is returned.
 *
 *   - Refusals (401 / 403): the DENY event is written before the refusal is
 *     returned.
 *   - Admissions: the handler runs, and the event is written AFTER it builds
 *     its response but BEFORE that response is returned to Next.js - i.e.
 *     before a single byte is sent. Its result is ALLOW (or SUCCESS for
 *     operations), or FAILURE if the handler answered >= 400 or threw.
 *   - A handler can write the event itself (createRecord / amendRecord inside
 *     the record transaction; getRecord before decrypting) and call
 *     `audit.markCommitted()`; the guard then writes nothing further.
 *
 * FAIL-CLOSED (decision C): if the audit write fails, the handler's response
 * is DISCARDED and the caller gets 503 AUDIT_UNAVAILABLE. Clinical data is
 * never released without a committed audit event.
 */

/** This request's audit context, handed to the handler. */
export interface RequestAudit extends ServiceAuditContext {
  /** Override the result the guard records after the handler returns. */
  setResult(result: AuditResult): void;
}

export interface GuardedContext<TParams> {
  request: NextRequest;
  params: TParams;
  principal: Principal;
  /** The decision that admitted this request, for the audit trail. */
  authz: AuthzResult;
  audit: RequestAudit;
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

interface AuditSpec {
  /** What this route does, in the audit vocabulary. Required on every route. */
  action: AuditAction;
  /**
   * Result recorded when an admitted request completes with status < 400.
   * ALLOW for disclosures (the default), SUCCESS for state changes.
   */
  successResult?: "ALLOW" | "SUCCESS";
}

export interface GuardOptions<TParams> {
  /** Require that the session was established with a second factor. */
  requireMfa?: boolean;
  /** Omit to require authentication only, with no resource-level check. */
  authorize?: AuthorizeSpec<TParams>;
  audit: AuditSpec;
}

/**
 * Next.js passes route params as a promise in the App Router; the guard awaits
 * them so handlers receive plain objects.
 */
type RouteContext<TParams> = { params: Promise<TParams> };

type Target = {
  targetType: AuditTargetType | null;
  targetId: string | null;
  targetOrganizationId: string | null;
};

const NO_TARGET: Target = {
  targetType: null,
  targetId: null,
  targetOrganizationId: null,
};

export function guard<TParams = Record<string, string>>(
  options: GuardOptions<TParams>,
  handler: GuardedHandler<TParams>,
) {
  const auditAction = options.audit.action;

  /** Writes one event; returns false (never throws) if it could not. */
  async function audit(event: Omit<AuditEventInput, "action">): Promise<boolean> {
    try {
      await recordAuditEvent({ ...event, action: auditAction });
      return true;
    } catch (error) {
      console.error(
        `[audit] write failed for ${auditAction}; refusing the request`,
        error instanceof AuditWriteError ? (error.cause ?? error) : error,
      );
      return false;
    }
  }

  /** A refusal, returned only once its DENY event is committed. */
  async function refuse(
    response: NextResponse,
    actor: AuditActor,
    detail: { policy: string; reason: string; purpose?: Purpose | null },
    target: Target = NO_TARGET,
  ): Promise<NextResponse> {
    const written = await audit({
      ...actor,
      ...target,
      result: "DENY",
      purpose: detail.purpose ?? null,
      policy: detail.policy,
      reason: detail.reason,
    });
    return written ? response : auditUnavailable();
  }

  return async (
    request: NextRequest,
    routeContext?: RouteContext<TParams>,
  ): Promise<NextResponse> => {
    // ---- 1. Authentication --------------------------------------------
    const token = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
    if (!token) {
      return refuse(unauthorized(), ANONYMOUS_ACTOR, {
        policy: AUDIT_POLICIES.AUTHENTICATION_REQUIRED,
        reason: AUDIT_REASONS.NO_SESSION_COOKIE,
      });
    }

    const claims = await readSessionToken(token);
    if (!claims) {
      return refuse(
        unauthorized("INVALID_SESSION", "Session is invalid or expired"),
        ANONYMOUS_ACTOR,
        {
          policy: AUDIT_POLICIES.AUTHENTICATION_REQUIRED,
          reason: AUDIT_REASONS.SESSION_INVALID,
        },
      );
    }

    const mfaSatisfied = claims.amr.includes("otp");
    const principal = await loadPrincipal({
      userId: claims.sub,
      mfaSatisfied,
    });

    if (!principal) {
      // A validly signed token for an account that no longer exists. The
      // claimed id is recorded; the role is not trusted from the token.
      return refuse(
        unauthorized("INVALID_SESSION", "Session is invalid or expired"),
        { ...ANONYMOUS_ACTOR, actorUserId: uuidOrNull(claims.sub) },
        {
          policy: AUDIT_POLICIES.AUTHENTICATION_REQUIRED,
          reason: AUDIT_REASONS.SESSION_INVALID,
        },
      );
    }

    const actor = actorOf(principal);

    if (options.requireMfa && !mfaSatisfied) {
      return refuse(
        unauthorized(
          "MFA_REQUIRED",
          "This action requires a session established with multi-factor authentication",
        ),
        actor,
        {
          policy: AUDIT_POLICIES.MFA_REQUIRED,
          reason: AUDIT_REASONS.SESSION_MFA_REQUIRED,
        },
      );
    }

    const params = ((await routeContext?.params) ?? {}) as TParams;

    // ---- 2. Authorisation ---------------------------------------------
    let authz: AuthzResult = {
      decision: "ALLOW",
      policy: "authenticated-only",
      reason: "Route requires authentication but declares no resource policy.",
    };
    let purposeOfUse: Purpose | null = null;
    // Routes with no resource policy act on the caller's own account.
    let target: Target = {
      targetType: "User",
      targetId: principal.id,
      targetOrganizationId: null,
    };

    if (options.authorize) {
      const { action, resource: resolveResource, purpose } = options.authorize;

      purposeOfUse =
        typeof purpose === "function" ? purpose(request) : purpose;

      if (!purposeOfUse) {
        return refuse(
          forbidden("A valid purpose-of-use must be declared"),
          actor,
          {
            policy: AUDIT_POLICIES.PURPOSE_REQUIRED,
            reason: AUDIT_REASONS.PURPOSE_REQUIRED,
          },
        );
      }

      let resource: Resource;
      try {
        resource = await resolveResource({ params, request, principal });
      } catch {
        const written = await audit({
          ...actor,
          result: "FAILURE",
          purpose: purposeOfUse,
          policy: AUDIT_POLICIES.RESOURCE_RESOLUTION,
          reason: AUDIT_REASONS.RESOURCE_UNRESOLVED,
        });
        return written ? serverError() : auditUnavailable();
      }

      target = {
        targetType: resource.type,
        // Route params are untrusted; anything that is not a UUID is dropped
        // rather than written into the log.
        targetId: uuidOrNull(resource.id),
        targetOrganizationId: uuidOrNull(resource.organizationId),
      };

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
        return refuse(
          forbidden(),
          actor,
          { policy: authz.policy, reason: authz.reason, purpose: purposeOfUse },
          target,
        );
      }
    }

    // ---- 3. Handler ----------------------------------------------------
    let committed = false;
    let resultOverride: AuditResult | null = null;
    const requestAudit: RequestAudit = {
      purpose: purposeOfUse,
      policy: authz.policy,
      reason: authz.reason,
      markCommitted() {
        committed = true;
      },
      setResult(result) {
        resultOverride = result;
      },
    };

    let response: NextResponse;
    let threw = false;
    try {
      response = await handler({
        request,
        params,
        principal,
        authz,
        audit: requestAudit,
      });
    } catch (error) {
      threw = true;
      console.error(`[guard] handler for ${auditAction} threw`, error);
      response = error instanceof AuditWriteError ? auditUnavailable() : serverError();
    }

    if (!committed) {
      const result: AuditResult =
        resultOverride ??
        (threw || response.status >= 400
          ? "FAILURE"
          : (options.audit.successResult ?? "ALLOW"));

      const written = await audit({
        ...actor,
        ...target,
        result,
        purpose: purposeOfUse,
        policy: authz.policy,
        reason: authz.reason,
      });
      // FAIL-CLOSED: the response built above is dropped, unsent.
      if (!written) return auditUnavailable();
    }

    return response;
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
