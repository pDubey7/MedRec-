import { guard, purposeFromHeader } from "@/lib/http/guard";
import { ok } from "@/lib/http/responses";
import { verifyEverything } from "@/lib/integrity";

export const runtime = "nodejs";

/**
 * GET /api/organizations/:organizationId/integrity — unified verification.
 *
 * Record chain + audit chain + Merkle batches, one verdict, the first broken
 * item per component, and the guarantee each failure code breaks. Records
 * after the last batch are reported as PENDING_BATCH (the open window), not
 * as a failure. Nothing is decrypted; the body is PHI-free.
 *
 * 200 with verdict INVALID for a tampered organisation: a failed
 * verification is a finding, not a server error.
 *
 * Authorisation: `integrity-report-review` (HOSPITAL_ADMIN of this org,
 * purpose OPERATIONS). Audited as INTEGRITY_VERIFY; that event is written
 * after the walk, so it is not part of the report it accompanies.
 */
export const GET = guard<{ organizationId: string }>(
  {
    audit: { action: "INTEGRITY_VERIFY" },
    authorize: {
      action: "read",
      purpose: purposeFromHeader,
      resource: ({ params }) => ({
        type: "IntegrityReport" as const,
        id: params.organizationId,
        organizationId: params.organizationId,
      }),
    },
  },
  async ({ params, authz }) => {
    const report = await verifyEverything(params.organizationId);
    return ok({ report, authz });
  },
);
