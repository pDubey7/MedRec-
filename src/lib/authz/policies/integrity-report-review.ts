import { allow, deny, type AuthzContext, type AuthzResult } from "../types";

import type { Policy } from "./types";

/**
 * Reading an organisation's unified integrity report, and sealing a Merkle
 * batch over its record chain.
 *
 * Mirrors `audit-log-review`. The report holds record and event ids, hashes,
 * signature verdicts and counts; no clinical content and no patient
 * identifiers, so no care relationship is needed. It does reveal the volume
 * and timing of an organisation's activity, so access is limited to:
 *
 *   - HOSPITAL_ADMIN (checked explicitly here as well as by the RBAC ceiling),
 *   - acting on THEIR OWN organisation,
 *   - under purpose OPERATIONS.
 */
export const integrityReportReviewPolicy: Policy = {
  id: "integrity-report-review",
  description:
    "An organisation's own administrator may verify its integrity and seal Merkle batches under purpose OPERATIONS.",

  appliesTo(context: AuthzContext): boolean {
    return context.resource.type === "IntegrityReport";
  },

  evaluate(context: AuthzContext): AuthzResult {
    const { user, resource, purpose } = context;

    if (user.role !== "HOSPITAL_ADMIN") {
      return deny(
        "integrity-report-review",
        `Role ${user.role} may not review an organisation integrity report.`,
      );
    }

    if (purpose !== "OPERATIONS") {
      return deny(
        "integrity-report-review",
        `Integrity review requires purpose OPERATIONS; got ${purpose}.`,
      );
    }

    if (
      !user.organizationId ||
      !resource.organizationId ||
      user.organizationId !== resource.organizationId
    ) {
      return deny(
        "integrity-report-review",
        "Only the organisation's own staff may review its integrity.",
      );
    }

    return allow(
      "integrity-report-review",
      "Administrator reviewing their own organisation's integrity for OPERATIONS.",
    );
  },
};
