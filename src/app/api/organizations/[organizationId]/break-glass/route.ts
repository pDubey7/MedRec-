import { listBreakGlassGrants } from "@/lib/break-glass";
import { guard } from "@/lib/http/guard";
import { ok } from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * GET /api/organizations/:organizationId/break-glass
 *
 * After-the-fact review of an organisation's break-glass grants, for its own
 * HOSPITAL_ADMIN under purpose OPERATIONS (break-glass-review policy).
 *
 * PHI-free: doctor, patient and grant ids, reason category, times, status,
 * the justification HASH and the number of reads made under each grant. The
 * justification itself is not returned (it is not even selected).
 */
export const GET = guard<{ organizationId: string }>(
  {
    // Same posture as the audit-log review routes, which do not require MFA:
    // the listing is PHI-free. See README "Consent and break-glass".
    audit: { action: "BREAK_GLASS_LIST" },
    authorize: {
      action: "list",
      purpose: "OPERATIONS",
      resource: ({ params }) => ({
        type: "BreakGlassGrant",
        organizationId: params.organizationId,
      }),
    },
  },
  async ({ params }) => ok({ grants: await listBreakGlassGrants(params.organizationId) }),
);
