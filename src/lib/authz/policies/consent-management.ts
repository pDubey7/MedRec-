import { allow, deny, type AuthzContext, type AuthzResult } from "../types";

import type { Policy } from "./types";

/**
 * Managing consent: only the patient, on their own record, under
 * PATIENT_ACCESS, may grant, revoke or list their consents.
 *
 * patient-self-access would already admit exactly this; the dedicated policy
 * makes the rule explicit and denies every other role outright, rather than
 * relying on the RBAC ceiling alone. Nobody acts on a patient's consent on
 * their behalf (no proxy / guardian model yet).
 */
export const consentManagementPolicy: Policy = {
  id: "consent-management",
  description: "A patient may grant, revoke and list their own consents under purpose PATIENT_ACCESS.",

  appliesTo(context: AuthzContext): boolean {
    return context.resource.type === "Consent";
  },

  evaluate(context: AuthzContext): AuthzResult {
    if (context.user.role !== "PATIENT") {
      return deny("consent-management", `Role ${context.user.role} may not manage a patient's consent.`);
    }
    if (context.relationship.type !== "SELF") {
      return deny("consent-management", "A patient may only manage their own consents.");
    }
    if (context.purpose !== "PATIENT_ACCESS") {
      return deny(
        "consent-management",
        `Consent management requires purpose PATIENT_ACCESS; got ${context.purpose}.`,
      );
    }
    return allow("consent-management", "Patient managing their own consents.");
  },
};
