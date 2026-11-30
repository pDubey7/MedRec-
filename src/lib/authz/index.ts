export { evaluate, isAllowed } from "./abac";
export { can, permissionsFor } from "./rbac";
export { resolveRelationship } from "./relationship";
export { POLICIES, type Policy } from "./policies";
export {
  allow,
  deny,
  NO_RELATIONSHIP,
  type Action,
  type AuthzContext,
  type AuthzResult,
  type AuthzUser,
  type Decision,
  type Purpose,
  type Relationship,
  type Resource,
  type ResourceType,
} from "./types";
export {
  isBreakGlassActive,
  isConsentActive,
} from "./policies";
export type {
  AccessGrantFacts,
  BreakGlassFact,
  ConsentFact,
} from "./types";
