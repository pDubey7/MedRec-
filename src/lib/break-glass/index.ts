/**
 * Break-glass emergency access (immutable, time-boxed, single-patient).
 * See service.ts. No update or delete function exists; triggers refuse both.
 */
export {
  BREAK_GLASS_LIFETIME_MS,
  breakGlassGrantOwner,
  justificationHash,
  listBreakGlassGrants,
  requestBreakGlass,
  revokeBreakGlass,
  type BreakGlassActor,
  type BreakGlassAuditHook,
  type BreakGlassChange,
  type BreakGlassGrantView,
  type BreakGlassReviewEntry,
  type RequestBreakGlassResult,
  type RevokeBreakGlassResult,
} from "./service";
export {
  requestBreakGlassSchema,
  revokeBreakGlassSchema,
  type RequestBreakGlassInput,
} from "./schemas";
