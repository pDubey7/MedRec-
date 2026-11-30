import { breakGlassGrantOwner, revokeBreakGlass, revokeBreakGlassSchema } from "@/lib/break-glass";
import { breakGlassRevokeAudit } from "@/lib/http/grant-audit";
import { guard } from "@/lib/http/guard";
import { badRequest, conflict, notFound, ok, validationFailed } from "@/lib/http/responses";

export const runtime = "nodejs";

/**
 * POST /api/break-glass/:grantId/revoke
 *
 * The doctor who opened a grant ends it early by INSERTing a revocation (the
 * grant row is immutable). Policy: break-glass, action revoke, owner only,
 * purpose EMERGENCY. BREAK_GLASS_REVOKE is written in the same transaction.
 */
export const POST = guard<{ grantId: string }>(
  {
    requireMfa: true,
    audit: { action: "BREAK_GLASS_REVOKE", successResult: "SUCCESS" },
    authorize: {
      action: "revoke",
      purpose: "EMERGENCY",
      resource: async ({ params }) => {
        const owner = await breakGlassGrantOwner(params.grantId);
        return {
          type: "BreakGlassGrant" as const,
          id: params.grantId,
          ...(owner
            ? { ownerUserId: owner.doctorId, organizationId: owner.organizationId, patientId: owner.patientId }
            : {}),
        };
      },
    },
  },
  async ({ request, params, principal, audit }) => {
    const text = await request.text();
    let body: unknown = {};
    if (text.trim() !== "") {
      try {
        body = JSON.parse(text);
      } catch {
        return badRequest("Request body must be valid JSON");
      }
    }
    const parsed = revokeBreakGlassSchema.safeParse(body);
    if (!parsed.success) return validationFailed(parsed.error.issues);

    const result = await revokeBreakGlass({
      doctor: principal,
      grantId: params.grantId,
      audit: breakGlassRevokeAudit(principal, audit),
    });
    if (!result.ok) {
      if (result.reason === "ALREADY_REVOKED") {
        return conflict("ALREADY_REVOKED", "This break-glass grant has already been ended");
      }
      return notFound("Break-glass grant not found");
    }

    audit.markCommitted();
    console.warn(`[break-glass] GRANT ENDED EARLY grant=${params.grantId} doctor=${principal.id}`);
    return ok({ grant: result.grant });
  },
);
