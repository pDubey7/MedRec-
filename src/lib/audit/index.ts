/**
 * The tamper-evident audit log.
 *
 * Write side (internal only - there is no HTTP route that writes events):
 *   - recordAuditEvent(input)          own transaction; resolves once COMMITTED
 *   - appendAuditEventTx(tx, input)    inside a caller's transaction
 *   - signAuditHead(organizationId)    signed checkpoint of the audit head
 *
 * Read side:
 *   - verifyAuditChain(organizationId) structured report, first broken event
 *   - verifyAuditEventSignature(row)   bare boolean
 *   - listAuditEvents(...)             paginated, PHI-free
 *
 * There is deliberately no update or delete function. Events are signed and
 * chained before insert (see append.ts), refused UPDATE/DELETE by a trigger,
 * and removable only by TRUNCATE as table owner.
 */
export {
  AuditWriteError,
  appendAuditEventTx,
  auditInTransaction,
  equaliseSigningWork,
  recordAuditEvent,
  type AuditWriteResult,
} from "./append";
export { signAuditHead, signAuditHeadIfAdvanced } from "./anchor";
export {
  auditAnchorHashPreimage,
  auditEventHashPreimage,
  computeAuditAnchorHash,
  computeAuditEventHash,
  computeAuditEventHashHex,
  AUDIT_ANCHOR_HASH_DOMAIN,
  AUDIT_EVENT_HASH_DOMAIN,
  type AuditEventHashInput,
} from "./event-hash";
export {
  AUDIT_PAGE_DEFAULT,
  AUDIT_PAGE_MAX,
  listAuditEvents,
  type AuditEventView,
  type AuditPage,
} from "./list";
export {
  actorOf,
  ANONYMOUS_ACTOR,
  AUDIT_POLICIES,
  AUDIT_REASONS,
  auditEventInputSchema,
  auditPurpose,
  normalizeAuditEvent,
  systemActor,
  uuidOrNull,
  type AuditActor,
  type AuditEventInput,
  type ServiceAuditContext,
} from "./schema";
export {
  AUDIT_EVENT_SELECT,
  auditHashInput,
  verifyAuditChain,
  verifyAuditEventSignature,
  type AuditChainVerificationReport,
  type AuditEventCheck,
  type AuditEventFailure,
  type AuditEventRow,
  type BrokenAuditEvent,
} from "./verify";
