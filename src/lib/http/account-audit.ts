import type { AuditAction } from "@/generated/prisma/enums";
import { actorOf, auditInTransaction } from "@/lib/audit";
import type { AccountAuditHook } from "@/lib/auth";

import type { RequestAudit } from "./guard";

/**
 * The SUCCESS event for a guarded route that changes the caller's own
 * account (MFA enrol / activate), written INSIDE the account change's
 * transaction instead of by guard() afterwards.
 *
 * The event is field-for-field what guard() would have written for this
 * request (same actor, `User` target, purpose, policy and reason from the
 * admitting decision). Only WHEN it is written changes: in the same
 * transaction, so a failed audit write rolls the change back. The route
 * calls `audit.markCommitted()` once the service returns, so the guard does
 * not write a second event. guard() itself is unchanged.
 */
export function accountChangeAudit(
  action: AuditAction,
  audit: Pick<RequestAudit, "purpose" | "policy" | "reason">,
): AccountAuditHook {
  return auditInTransaction((account: Parameters<AccountAuditHook["write"]>[1]) => ({
    ...actorOf(account),
    action,
    targetType: "User",
    targetId: account.id,
    targetOrganizationId: null,
    result: "SUCCESS",
    purpose: audit.purpose,
    policy: audit.policy,
    reason: audit.reason,
  }));
}
