import { verifyAuditChain } from "@/lib/audit";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { ok } from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * GET /api/organizations/:organizationId/audit/verify — full audit-chain check.
 *
 * Walks the org's audit chain from genesis: recomputes every event hash,
 * checks every link and signature, checks the latest audit anchor, and names
 * the FIRST broken event. 200 with `valid: false` for a tampered chain - a
 * failed verification is a finding, not a server error.
 *
 * Authorisation: `audit-log-review` (HOSPITAL_ADMIN of this org, purpose
 * OPERATIONS). The call itself is audited (AUDIT_CHAIN_VERIFY); that event is
 * written after the walk, so it is not part of the report it accompanies.
 */
export const GET = guard<{ organizationId: string }>(
  {
    audit: { action: "AUDIT_CHAIN_VERIFY" },
    authorize: {
      action: "read",
      purpose: purposeFromHeader,
      resource: ({ params }) => ({
        type: "AuditLog" as const,
        id: params.organizationId,
        organizationId: params.organizationId,
      }),
    },
  },
  async ({ params, authz }) => {
    const report = await verifyAuditChain(params.organizationId);
    return ok({ report, authz });
  },
);
