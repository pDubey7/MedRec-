import { auditLogReviewPolicy } from "./audit-log-review";
import { breakGlassAccessPolicy, breakGlassGrantPolicy } from "./break-glass";
import { chainIntegrityAuditPolicy } from "./chain-integrity-audit";
import { clinicalAccessPolicy } from "./clinical-access";
import { consentPolicy } from "./consent";
import { consentManagementPolicy } from "./consent-management";
import { integrityReportReviewPolicy } from "./integrity-report-review";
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
 *
 * `clinicalAccessPolicy` stands where `treatmentRelationshipPolicy` stood. It
 * is treatment-relationship OR consent OR break-glass, and returns
 * treatment-relationship's own result unchanged whenever the subject holds no
 * consent or break-glass grant (see clinical-access.ts). Consent and
 * break-glass access are therefore not listed separately: on their own, under
 * deny-overrides, they could never outvote the treatment denial.
 */
export const POLICIES: ReadonlyArray<Policy> = [
  rbacCeilingPolicy,
  // Before patient-self-access: both ALLOW a patient managing their own
  // consent, and the evaluator reports the FIRST permit, so this puts the
  // specific policy id on the audit trail. It applies only to Consent.
  consentManagementPolicy,
  patientSelfAccessPolicy,
  clinicalAccessPolicy,
  researchDeidentificationPolicy,
  chainIntegrityAuditPolicy,
  auditLogReviewPolicy,
  integrityReportReviewPolicy,
  breakGlassGrantPolicy,
];

export {
  auditLogReviewPolicy,
  breakGlassAccessPolicy,
  breakGlassGrantPolicy,
  chainIntegrityAuditPolicy,
  clinicalAccessPolicy,
  consentManagementPolicy,
  consentPolicy,
  integrityReportReviewPolicy,
  patientSelfAccessPolicy,
  rbacCeilingPolicy,
  researchDeidentificationPolicy,
  treatmentRelationshipPolicy,
};
export { isConsentActive } from "./consent";
export { isBreakGlassActive } from "./break-glass";
export type { Policy };
