import { z } from "zod";

import { AUDIT_PAGE_DEFAULT, AUDIT_PAGE_MAX, listAuditEvents } from "@/lib/audit";
import { guard, purposeFromHeader } from "@/lib/http/guard";
import { ok, validationFailed } from "@/lib/http/responses";

export const runtime = "nodejs";

const querySchema = z.object({
  before: z.coerce.number().int().positive().optional(),
  limit: z.coerce.number().int().min(1).max(AUDIT_PAGE_MAX).default(AUDIT_PAGE_DEFAULT),
});

/**
 * GET /api/organizations/:organizationId/audit?limit=50&before=<seq>
 *
 * The org's audit events, newest first, cursor-paginated on `seq`. PHI-free:
 * the closed event shape only (no record content, no patient identifiers
 * beyond the target id of a PATIENT_PROFILE_READ). Read-only: there is no
 * route that writes, edits or deletes audit events.
 *
 * Authorisation: `audit-log-review`, same as /audit/verify. Audited as
 * AUDIT_LOG_LIST.
 */
export const GET = guard<{ organizationId: string }>(
  {
    audit: { action: "AUDIT_LOG_LIST" },
    authorize: {
      action: "list",
      purpose: purposeFromHeader,
      resource: ({ params }) => ({
        type: "AuditLog" as const,
        id: params.organizationId,
        organizationId: params.organizationId,
      }),
    },
  },
  async ({ request, params, authz }) => {
    const query = querySchema.safeParse(
      Object.fromEntries(new URL(request.url).searchParams),
    );
    if (!query.success) return validationFailed(query.error.issues);

    const page = await listAuditEvents({
      organizationId: params.organizationId,
      before: query.data.before ?? null,
      limit: query.data.limit,
    });
    return ok({ ...page, authz });
  },
);
