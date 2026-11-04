import { allow, deny, type AuthzContext, type AuthzResult } from "../types";

import type { Policy } from "./types";

/**
 * Verifying an organisation's tamper-evident record chain.
 *
 * The chain report holds record ids, chain positions, hashes and signature
 * verdicts. It holds no clinical content and no patient identifiers, so it
 * does not need a care relationship. It does reveal how many records an
 * organisation holds and when they were written, so it is limited to:
 *
 *   - roles the RBAC ceiling admits for RecordChain:read (HOSPITAL_ADMIN),
 *   - acting on THEIR OWN organisation's chain,
 *   - under purpose OPERATIONS (integrity checking is an operational audit,
 *     not treatment).
 */
export const chainIntegrityAuditPolicy: Policy = {
  id: "chain-integrity-audit",
  description:
    "An organisation's own administrator may verify its record chain under purpose OPERATIONS.",

  appliesTo(context: AuthzContext): boolean {
    return context.resource.type === "RecordChain";
  },

  evaluate(context: AuthzContext): AuthzResult {
    const { user, resource, purpose } = context;

    if (purpose !== "OPERATIONS") {
      return deny(
        "chain-integrity-audit",
        `Chain verification requires purpose OPERATIONS; got ${purpose}.`,
      );
    }

    if (
      !user.organizationId ||
      !resource.organizationId ||
      user.organizationId !== resource.organizationId
    ) {
      return deny(
        "chain-integrity-audit",
        "Only the organisation's own staff may verify its chain.",
      );
    }

    return allow(
      "chain-integrity-audit",
      "Administrator verifying their own organisation's chain for OPERATIONS.",
    );
  },
};
