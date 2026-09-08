import type { AuthzContext, AuthzResult } from "../types";

/**
 * A single, independently testable authorisation rule.
 *
 * Policies are pure functions of the context. They never read the database —
 * the caller is responsible for materialising the relationship and resource
 * facts first, which keeps decisions reproducible and cheap to unit-test.
 */
export interface Policy {
  /** Stable identifier recorded on every decision. */
  readonly id: string;
  readonly description: string;

  /** True when this policy has an opinion about the context. */
  appliesTo(context: AuthzContext): boolean;

  evaluate(context: AuthzContext): AuthzResult;
}
