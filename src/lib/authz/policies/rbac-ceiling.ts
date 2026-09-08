import { can } from "../rbac";
import { deny, type AuthzContext, type AuthzResult } from "../types";

import type { Policy } from "./types";

/**
 * The role gate, expressed as a policy so it participates in the same
 * deny-overrides combination as everything else.
 *
 * It can only ever deny: clearing the role ceiling is necessary for access,
 * never sufficient.
 */
export const rbacCeilingPolicy: Policy = {
  id: "rbac-ceiling",
  description:
    "Denies any action the subject's role cannot perform on this resource type.",

  appliesTo(context: AuthzContext): boolean {
    return !can(context.user, context.action, context.resource);
  },

  evaluate(context: AuthzContext): AuthzResult {
    return deny(
      "rbac-ceiling",
      `Role ${context.user.role} may not ${context.action} a ${context.resource.type}.`,
    );
  },
};
