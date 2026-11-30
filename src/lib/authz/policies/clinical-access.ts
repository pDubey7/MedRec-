import type { AuthzContext, AuthzResult } from "../types";

import { breakGlassAccessPolicy } from "./break-glass";
import { consentPolicy } from "./consent";
import { treatmentRelationshipPolicy } from "./treatment-relationship";
import type { Policy } from "./types";

/**
 * Clinical access = treatment relationship OR consent OR break-glass.
 *
 * WHY A COMPOSITE. The evaluator is deny-overrides (abac.ts), and
 * treatment-relationship DENIES a clinician who has no care relationship. A
 * separate consent policy returning ALLOW would therefore always lose to that
 * denial: under deny-overrides you cannot add an alternative route by adding
 * a policy. The three routes are combined here instead, with permit-overrides
 * WITHIN clinical access only, and this composite takes treatment-
 * relationship's place in POLICIES. Neither guard() nor the evaluator nor
 * treatment-relationship.ts is changed.
 *
 * BEHAVIOUR IS UNCHANGED WITHOUT GRANTS. `appliesTo` is exactly
 * treatment-relationship's. If treatment-relationship allows, its result is
 * returned as is. If it denies and the subject holds no grant for the patient
 * (`relationship.grants` absent, which resolveRelationship guarantees when
 * there are none), its denial is returned as is: same decision, same policy
 * id, same reason. Only a subject who HOLDS a consent or break-glass grant can
 * see a different answer.
 *
 * Every other policy still runs alongside this one: the RBAC ceiling (so a
 * consent cannot give a role a capability it lacks) and
 * research-deidentification both still deny on their own.
 *
 * Which denial is reported when grants exist but do not cover the request:
 * EMERGENCY reports the break-glass reason; any other purpose reports the
 * consent reason. Either way the decision is DENY.
 */
export const clinicalAccessPolicy: Policy = {
  id: "clinical-access",
  description:
    "Clinical data is reachable through an active treatment relationship, an active patient consent, or an active break-glass grant.",

  appliesTo(context: AuthzContext): boolean {
    return treatmentRelationshipPolicy.appliesTo(context);
  },

  evaluate(context: AuthzContext): AuthzResult {
    const treatment = treatmentRelationshipPolicy.evaluate(context);
    if (treatment.decision === "ALLOW") return treatment;

    const grants = context.relationship.grants;
    if (!grants) return treatment;

    if (context.purpose === "EMERGENCY") {
      return grants.breakGlass.length > 0 ? breakGlassAccessPolicy.evaluate(context) : treatment;
    }

    return consentPolicy.appliesTo(context) ? consentPolicy.evaluate(context) : treatment;
  },
};
