import { permissionsFor } from "@/lib/authz";
import { guard } from "@/lib/http/guard";
import { ok } from "@/lib/http/responses";

/**
 * GET /api/me
 *
 * Authentication only — no resource policy — so it doubles as a demonstration
 * of `guard` with an empty options object.
 *
 * The permission matrix is returned so a client can build UI affordances, but
 * it is a *ceiling*, not a promise: every individual record still goes through
 * the ABAC evaluator on access.
 */
export const GET = guard({ audit: { action: "SESSION_READ" } }, async ({ principal }) => {
  return ok({
    id: principal.id,
    email: principal.email,
    role: principal.role,
    organizationId: principal.organizationId,
    mfaEnabled: principal.mfaEnabled,
    mfaSatisfied: principal.mfaSatisfied,
    permissions: permissionsFor(principal.role),
  });
});
