import { allow, deny, type AuthzContext, type AuthzResult } from "../types";

import type { Policy } from "./types";

/**
 * Reading and verifying an organisation's audit log.
 *
 * Mirrors `chain-integrity-audit`. Audit events are PHI-free (actor ids,
 * roles, actions, target ids, decisions), so no care relationship is needed,
 * but they reveal who accessed what and when, so access is limited to:
 *
 *   - HOSPITAL_ADMIN (checked explicitly here as well as by the RBAC ceiling,
 *     because the ceiling also grants PATIENT AuditLog:read/list for a future
 *     "who accessed my record" view, which is out of scope and must not be
 *     reachable through this policy),
 *   - acting on THEIR OWN organisation's log,
 *   - under purpose OPERATIONS.
 */
export const auditLogReviewPolicy: Policy = {
  id: "audit-log-review",
  description:
    "An organisation's own administrator may read and verify its audit log under purpose OPERATIONS.",

  appliesTo(context: AuthzContext): boolean {
    return context.resource.type === "AuditLog";
  },

  evaluate(context: AuthzContext): AuthzResult {
    const { user, resource, purpose } = context;

    if (user.role !== "HOSPITAL_ADMIN") {
      return deny(
        "audit-log-review",
        `Role ${user.role} may not review an organisation audit log.`,
      );
    }

    if (purpose !== "OPERATIONS") {
      return deny(
        "audit-log-review",
        `Audit log review requires purpose OPERATIONS; got ${purpose}.`,
      );
    }

    if (
      !user.organizationId ||
      !resource.organizationId ||
      user.organizationId !== resource.organizationId
    ) {
      return deny(
        "audit-log-review",
        "Only the organisation's own staff may review its audit log.",
      );
    }

    return allow(
      "audit-log-review",
      "Administrator reviewing their own organisation's audit log for OPERATIONS.",
    );
  },
};
