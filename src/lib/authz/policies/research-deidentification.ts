import { allow, deny, type AuthzContext, type AuthzResult } from "../types";

import type { Policy } from "./types";

/**
 * Secondary use of data for research.
 *
 * Researchers are confined to de-identified datasets under purpose RESEARCH.
 * The de-identification flag is a property of the resource, so a dataset that
 * has not been through that pipeline is unreachable regardless of role.
 */
export const researchDeidentificationPolicy: Policy = {
  id: "research-deidentification",
  description:
    "A researcher may only touch de-identified data, and only under purpose RESEARCH.",

  appliesTo(context: AuthzContext): boolean {
    return context.user.role === "RESEARCHER" || context.purpose === "RESEARCH";
  },

  evaluate(context: AuthzContext): AuthzResult {
    if (context.purpose !== "RESEARCH") {
      return deny(
        "research-deidentification",
        `A researcher must act under purpose RESEARCH; got ${context.purpose}.`,
      );
    }

    if (context.resource.deIdentified !== true) {
      return deny(
        "research-deidentification",
        "Research access is limited to de-identified data.",
      );
    }

    if (context.user.role !== "RESEARCHER") {
      return deny(
        "research-deidentification",
        `Purpose RESEARCH is not available to role ${context.user.role}.`,
      );
    }

    return allow(
      "research-deidentification",
      "De-identified dataset accessed by a researcher under purpose RESEARCH.",
    );
  },
};
