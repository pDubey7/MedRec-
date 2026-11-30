import {
  allow,
  deny,
  type Action,
  type AuthzContext,
  type AuthzResult,
  type BreakGlassFact,
} from "../types";

import type { Policy } from "./types";

/**
 * Break-glass: route (c) to a patient's clinical data, for emergencies.
 *
 * Two policies, one id family:
 *
 *   breakGlassAccessPolicy  ("break-glass")  reading a patient's chart under
 *     an active grant. Not in POLICIES on its own: it is an arm of
 *     `clinical-access` (see there for why).
 *
 *   breakGlassGrantPolicy   ("break-glass" / "break-glass-review")  the
 *     grants themselves: a doctor creating or ending one, an administrator
 *     reviewing their organisation's grants.
 *
 * A grant is ACTIVE at `asOf` iff grantedAt <= asOf < expiresAt and it has
 * not been revoked. It names ONE doctor and ONE patient; resolveRelationship
 * only loads the requesting doctor's grants for the requested patient, so a
 * grant for patient A is never even seen on a request for patient B.
 *
 * What this policy cannot see (it is pure) is the SESSION. The MFA and fresh
 * re-authentication requirements are enforced where the grant is created
 * (POST /api/break-glass); see that route.
 */

const BREAK_GLASS_ACTIONS = new Set<Action>(["read", "list"]);

export function isBreakGlassActive(grant: BreakGlassFact, asOf: Date): boolean {
  const t = asOf.getTime();
  return !grant.revoked && grant.grantedAt.getTime() <= t && t < grant.expiresAt.getTime();
}

export const breakGlassAccessPolicy: Policy = {
  id: "break-glass",
  description:
    "A doctor holding an active break-glass grant for this patient may read their chart under purpose EMERGENCY.",

  appliesTo(context: AuthzContext): boolean {
    return context.purpose === "EMERGENCY";
  },

  evaluate(context: AuthzContext): AuthzResult {
    if (context.user.role !== "DOCTOR") {
      return deny("break-glass", `Break-glass is not available to role ${context.user.role}.`);
    }
    if (context.purpose !== "EMERGENCY") {
      return deny("break-glass", `Break-glass requires purpose EMERGENCY; got ${context.purpose}.`);
    }
    if (!BREAK_GLASS_ACTIONS.has(context.action)) {
      return deny("break-glass", `Break-glass does not permit ${context.action}.`);
    }

    const grants = context.relationship.grants;
    const active = grants?.breakGlass.find((grant) => isBreakGlassActive(grant, grants.asOf));
    if (!grants || !active) {
      return deny("break-glass", "No active break-glass grant for this doctor and patient.");
    }

    return allow(
      "break-glass",
      `BREAK-GLASS emergency access under grant ${active.id}, expires ${active.expiresAt.toISOString()}.`,
    );
  },
};

export const breakGlassGrantPolicy: Policy = {
  id: "break-glass",
  description:
    "A doctor may open (and end) their own break-glass grant under EMERGENCY; an administrator may review their organisation's grants under OPERATIONS.",

  appliesTo(context: AuthzContext): boolean {
    return context.resource.type === "BreakGlassGrant";
  },

  evaluate(context: AuthzContext): AuthzResult {
    const { user, action, resource, purpose, relationship } = context;

    if (action === "list") {
      if (user.role !== "HOSPITAL_ADMIN") {
        return deny("break-glass-review", `Role ${user.role} may not review break-glass grants.`);
      }
      if (purpose !== "OPERATIONS") {
        return deny("break-glass-review", `Break-glass review requires purpose OPERATIONS; got ${purpose}.`);
      }
      if (!user.organizationId || user.organizationId !== resource.organizationId) {
        return deny("break-glass-review", "Only the organisation's own administrator may review its grants.");
      }
      return allow(
        "break-glass-review",
        "Administrator reviewing their own organisation's break-glass grants for OPERATIONS.",
      );
    }

    if (user.role !== "DOCTOR") {
      return deny("break-glass", `Break-glass is not available to role ${user.role}.`);
    }
    if (purpose !== "EMERGENCY") {
      return deny("break-glass", `Break-glass requires purpose EMERGENCY; got ${purpose}.`);
    }
    if (!user.organizationId) {
      return deny("break-glass", "A break-glass doctor must belong to an organisation.");
    }

    if (action === "create") {
      if (!resource.patientId) {
        return deny("break-glass", "Break-glass must name exactly one patient.");
      }
      if (relationship.type === "SELF") {
        return deny("break-glass", "Break-glass may not be used on one's own record.");
      }
      return allow("break-glass", "Doctor opening an emergency break-glass grant for one patient.");
    }

    if (action === "revoke") {
      if (!resource.ownerUserId || resource.ownerUserId !== user.id) {
        return deny("break-glass", "Only the doctor who opened a break-glass grant may end it.");
      }
      return allow("break-glass", "Doctor ending their own break-glass grant early.");
    }

    return deny("break-glass", `Break-glass grants do not support ${action}.`);
  },
};
