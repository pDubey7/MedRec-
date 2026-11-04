import { hashObject } from "@/lib/crypto";

/**
 * The audit event hash: what each event's signature covers and what the next
 * event in the org's audit chain links to.
 *
 * Same rules as lib/chain/record-hash.ts:
 *
 *   - A canonical OBJECT through `canonicalize()` (via `hashObject`), never a
 *     joined string.
 *   - Stored (`eventHash`) for linking and inspection only; every verifier
 *     recomputes it from the row's own fields.
 *   - Covers every stored field of the event, including the chain position
 *     (`seq`), the link (`previousHash`) and the signing-key identity.
 *   - Domain-separated from record hashes and from both anchor kinds, so an
 *     audit signature can never be presented as a record or anchor signature
 *     made by the same org key.
 *
 * Changing this preimage is a breaking change to every stored signature.
 */

export const AUDIT_EVENT_HASH_DOMAIN = "medrec.audit-chain.v1";
export const AUDIT_ANCHOR_HASH_DOMAIN = "medrec.audit-anchor.v1";

export interface AuditEventHashInput {
  eventId: string;
  organizationId: string;
  seq: number;
  actorUserId: string | null;
  actorRole: string;
  action: string;
  targetType: string | null;
  targetId: string | null;
  result: string;
  purpose: string | null;
  policy: string | null;
  reason: string | null;
  timestamp: Date;
  previousHash: string;
  signingKeyRef: string;
  keyVersion: number;
}

export function auditEventHashPreimage(
  input: AuditEventHashInput,
): Record<string, unknown> {
  return {
    domain: AUDIT_EVENT_HASH_DOMAIN,
    eventId: input.eventId,
    organizationId: input.organizationId,
    seq: input.seq,
    actorUserId: input.actorUserId,
    actorRole: input.actorRole,
    action: input.action,
    targetType: input.targetType,
    targetId: input.targetId,
    result: input.result,
    purpose: input.purpose,
    policy: input.policy,
    reason: input.reason,
    timestamp: input.timestamp.toISOString(),
    previousHash: input.previousHash,
    signingKeyRef: input.signingKeyRef,
    keyVersion: input.keyVersion,
  };
}

/** The 32-byte digest that is signed. */
export function computeAuditEventHash(input: AuditEventHashInput): Buffer {
  return hashObject(auditEventHashPreimage(input));
}

export function computeAuditEventHashHex(input: AuditEventHashInput): string {
  return computeAuditEventHash(input).toString("hex");
}

export interface AuditAnchorHashInput {
  organizationId: string;
  headHash: string;
  count: number;
  timestamp: Date;
  signingKeyRef: string;
  keyVersion: number;
}

/** What an AuditAnchor signs. Binds org and count, like the record anchor. */
export function auditAnchorHashPreimage(
  input: AuditAnchorHashInput,
): Record<string, unknown> {
  return {
    domain: AUDIT_ANCHOR_HASH_DOMAIN,
    organizationId: input.organizationId,
    headHash: input.headHash,
    count: input.count,
    timestamp: input.timestamp.toISOString(),
    signingKeyRef: input.signingKeyRef,
    keyVersion: input.keyVersion,
  };
}

export function computeAuditAnchorHash(input: AuditAnchorHashInput): Buffer {
  return hashObject(auditAnchorHashPreimage(input));
}
