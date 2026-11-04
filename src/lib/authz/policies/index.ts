import { auditLogReviewPolicy } from "./audit-log-review";
import { chainIntegrityAuditPolicy } from "./chain-integrity-audit";
import { patientSelfAccessPolicy } from "./patient-self-access";
import { rbacCeilingPolicy } from "./rbac-ceiling";
import { researchDeidentificationPolicy } from "./research-deidentification";
import { treatmentRelationshipPolicy } from "./treatment-relationship";
import type { Policy } from "./types";

/**
 * The active policy set.
 *
 * Order is irrelevant to the outcome — the evaluator combines results with
 * deny-overrides — but the list is kept in rough order of specificity so it
 * reads as a policy document.
 */
export const POLICIES: ReadonlyArray<Policy> = [
  rbacCeilingPolicy,
  patientSelfAccessPolicy,
  treatmentRelationshipPolicy,
  researchDeidentificationPolicy,
  chainIntegrityAuditPolicy,
  auditLogReviewPolicy,
];

export {
  auditLogReviewPolicy,
  chainIntegrityAuditPolicy,
  patientSelfAccessPolicy,
  rbacCeilingPolicy,
  researchDeidentificationPolicy,
  treatmentRelationshipPolicy,
};
export type { Policy };
