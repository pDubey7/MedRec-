import { verifyChain } from "@/lib/chain";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { ok } from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * GET /api/organizations/:organizationId/chain/verify — full chain audit.
 *
 * Walks the organisation's chain from genesis, recomputes every hash, checks
 * every link and per-record signature, and checks the latest signed anchor.
 * Returns the structured report, including the first broken link.
 *
 * Authorisation: the `chain-integrity-audit` policy. Only a HOSPITAL_ADMIN of
 * this same organisation, under purpose OPERATIONS. Responds 200 with
 * `valid: false` for a tampered chain. A failed verification is a finding,
 * not a server error.
 */
export const GET = guard<{ organizationId: string }>(
  {
    audit: { action: "RECORD_CHAIN_VERIFY" },
    authorize: {
      action: "read",
      purpose: purposeFromHeader,
      resource: ({ params }) => ({
        type: "RecordChain" as const,
        id: params.organizationId,
        organizationId: params.organizationId,
      }),
    },
  },
  async ({ params, authz }) => {
    const report = await verifyChain(params.organizationId);
    return ok({ report, authz });
  },
);
