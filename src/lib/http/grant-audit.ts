import type { BreakGlassReason } from "@/generated/prisma/enums";
import { actorOf, AUDIT_REASONS, auditInTransaction } from "@/lib/audit";
import type { Principal } from "@/lib/auth";
import type { BreakGlassAuditHook, BreakGlassChange } from "@/lib/break-glass";
import type { ConsentAuditHook, ConsentChange } from "@/lib/consent";

import type { RequestAudit } from "./guard";

/**
 * In-transaction audit events for consent and break-glass changes.
 *
 * The same pattern as `accountChangeAudit` (account-audit.ts): the service
 * runs `write(tx, change)` inside the transaction that INSERTs the grant or
 * revocation, so the change and its signed, chained SUCCESS event commit or
 * roll back together. The route calls `audit.markCommitted()` afterwards and
 * guard() writes nothing further. guard() itself is unchanged.
 *
 * Purpose and policy come from the decision that admitted the request. Every
 * field is PHI-free: ids, enums, fixed strings, a hex digest. In particular
 * the break-glass justification never reaches this file - only its hash.
 */

type Decision = Pick<RequestAudit, "purpose" | "policy" | "reason">;

export function consentChangeAudit(
  action: "CONSENT_GRANT" | "CONSENT_REVOKE",
  principal: Principal,
  audit: Decision,
): ConsentAuditHook {
  return auditInTransaction((change: ConsentChange) => ({
    ...actorOf(principal),
    action,
    targetType: "Consent",
    targetId: change.consentId,
    // The grantee's organisation: the event is signed into ITS chain, since
    // the patient (who has no organisation) has no key of their own.
    targetOrganizationId: change.granteeOrganizationId,
    result: "SUCCESS",
    purpose: audit.purpose,
    policy: audit.policy,
    reason:
      action === "CONSENT_GRANT" ? AUDIT_REASONS.CONSENT_GRANTED : AUDIT_REASONS.CONSENT_REVOKED,
  }));
}

/**
 * The BREAK_GLASS_GRANT reason: category, lifetime, expiry and the
 * justification's hash. Printable ASCII, well under the 300-char bound.
 */
export function breakGlassGrantReason(change: {
  reasonCategory: BreakGlassReason;
  expiresAt: Date;
  justificationHash: string;
}): string {
  return (
    `BREAK-GLASS opened: category=${change.reasonCategory}; lifetime=30m; ` +
    `expires=${change.expiresAt.toISOString()}; justification-sha256=${change.justificationHash}`
  );
}

export function breakGlassGrantAudit(
  principal: Principal,
  audit: Decision,
): BreakGlassAuditHook<BreakGlassChange> {
  return auditInTransaction((change: BreakGlassChange) => ({
    ...actorOf(principal),
    action: "BREAK_GLASS_GRANT",
    targetType: "BreakGlassGrant",
    targetId: change.grantId,
    targetOrganizationId: change.organizationId,
    result: "SUCCESS",
    purpose: "EMERGENCY",
    policy: audit.policy,
    reason: breakGlassGrantReason(change),
  }));
}

export function breakGlassRevokeAudit(
  principal: Principal,
  audit: Decision,
): BreakGlassAuditHook<{ grantId: string; organizationId: string }> {
  return auditInTransaction((change: { grantId: string; organizationId: string }) => ({
    ...actorOf(principal),
    action: "BREAK_GLASS_REVOKE",
    targetType: "BreakGlassGrant",
    targetId: change.grantId,
    targetOrganizationId: change.organizationId,
    result: "SUCCESS",
    purpose: "EMERGENCY",
    policy: audit.policy,
    reason: AUDIT_REASONS.BREAK_GLASS_ENDED,
  }));
}
