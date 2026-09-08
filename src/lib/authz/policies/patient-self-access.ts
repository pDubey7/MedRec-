import { allow, deny, type AuthzContext, type AuthzResult } from "../types";

import type { Policy } from "./types";

/**
 * A patient reaching their own record.
 *
 * The subject must actually be that patient — `relationship.type === "SELF"`,
 * resolved from the database — and must be acting under PATIENT_ACCESS. A
 * patient cannot borrow a clinical purpose to widen their own reach.
 */
export const patientSelfAccessPolicy: Policy = {
  id: "patient-self-access",
  description:
    "A patient may read and share their own record under purpose PATIENT_ACCESS.",

  appliesTo(context: AuthzContext): boolean {
    return context.user.role === "PATIENT";
  },

  evaluate(context: AuthzContext): AuthzResult {
    if (context.relationship.type !== "SELF") {
      return deny(
        "patient-self-access",
        "A patient may only access their own record.",
      );
    }

    if (context.purpose !== "PATIENT_ACCESS") {
      return deny(
        "patient-self-access",
        `A patient must act under purpose PATIENT_ACCESS; got ${context.purpose}.`,
      );
    }

    return allow(
      "patient-self-access",
      "Subject is the patient the resource belongs to.",
    );
  },
};
