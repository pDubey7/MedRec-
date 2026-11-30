/**
 * Patient consent (event-sourced, append-only). See service.ts.
 *
 * Exports grant / revoke / list only. There is no update or delete function,
 * and the tables refuse both by trigger.
 */
export {
  grantConsent,
  listConsents,
  revokeConsent,
  type ConsentAuditHook,
  type ConsentChange,
  type ConsentStatus,
  type ConsentView,
  type GrantConsentResult,
  type RevokeConsentResult,
} from "./service";
export { grantConsentSchema, revokeConsentSchema, type GrantConsentInput } from "./schemas";
