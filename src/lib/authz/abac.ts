import { POLICIES, type Policy } from "./policies";
import { deny, type AuthzContext, type AuthzResult } from "./types";

/**
 * Attribute-based access control evaluator.
 *
 * Combining algorithm: **deny-overrides, closed by default.**
 *
 *   1. Any applicable policy returning DENY decides the request.
 *   2. Otherwise at least one applicable policy must return ALLOW.
 *   3. A context no policy speaks to is denied.
 *
 * Rule 3 is the important one: adding a new resource type or purpose to the
 * system makes it inaccessible until someone writes a policy for it, rather
 * than accidentally exposing it.
 */
export function evaluate(
  context: AuthzContext,
  policies: ReadonlyArray<Policy> = POLICIES,
): AuthzResult {
  const applicable = policies.filter((policy) => policy.appliesTo(context));

  if (applicable.length === 0) {
    return deny(
      "default-deny",
      `No policy covers ${context.user.role} performing ${context.action} on ${context.resource.type}.`,
    );
  }

  const results = applicable.map((policy) => policy.evaluate(context));

  const denial = results.find((result) => result.decision === "DENY");
  if (denial) {
    return denial;
  }

  const permit = results.find((result) => result.decision === "ALLOW");
  if (permit) {
    return permit;
  }

  return deny(
    "default-deny",
    "No policy granted access, and access is closed by default.",
  );
}

/** Convenience wrapper for call sites that only need the boolean. */
export function isAllowed(context: AuthzContext): boolean {
  return evaluate(context).decision === "ALLOW";
}
