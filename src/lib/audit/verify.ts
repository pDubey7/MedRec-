import { Prisma } from "@/generated/prisma/client";
import type { AnchorCheck } from "@/lib/chain";
import { expectedKeyFor, type ExpectedKey } from "@/lib/chain/verify";
import { GENESIS_HASH } from "@/lib/chain/record-hash";
import { verify } from "@/lib/crypto";
import { prisma } from "@/lib/db";

import {
  computeAuditAnchorHash,
  computeAuditEventHash,
  type AuditEventHashInput,
} from "./event-hash";

/**
 * Verification of audit-event signatures, the audit hash chain and the
 * latest audit anchor. Same semantics as lib/chain's verifyChain:
 *
 *   - Public material only: the org PUBLIC key via the KMS, and the rows.
 *   - Every hash is RECOMPUTED from the row's own fields; stored hash columns
 *     are compared, never trusted.
 *   - A missing or empty signature is INVALID. There is no "unsigned" or
 *     "unanchored" verdict for an event.
 *   - Anchor status NONE is not a failure. But until a first anchor exists,
 *     deleting the newest events is undetectable (the shorter chain is
 *     internally valid), and events after the latest anchor have the same
 *     exposure.
 *   - The walk reports every event and names the FIRST broken one.
 *
 * The unattributed store (audit_unattributed_events) is not part of any
 * org chain and is not verified here: it has no signatures to verify.
 */

export const AUDIT_EVENT_SELECT = {
  id: true,
  organizationId: true,
  seq: true,
  actorUserId: true,
  actorRole: true,
  action: true,
  targetType: true,
  targetId: true,
  result: true,
  purpose: true,
  policy: true,
  reason: true,
  timestamp: true,
  previousHash: true,
  eventHash: true,
  signature: true,
  signingKeyRef: true,
  keyVersion: true,
} as const;

export type AuditEventRow = Prisma.AuditEventGetPayload<{
  select: typeof AUDIT_EVENT_SELECT;
}>;

export function auditHashInput(
  row: AuditEventRow,
  previousHash: string = row.previousHash,
): AuditEventHashInput {
  return {
    eventId: row.id,
    organizationId: row.organizationId,
    seq: row.seq,
    actorUserId: row.actorUserId,
    actorRole: row.actorRole,
    action: row.action,
    targetType: row.targetType,
    targetId: row.targetId,
    result: row.result,
    purpose: row.purpose,
    policy: row.policy,
    reason: row.reason,
    timestamp: row.timestamp,
    previousHash,
    signingKeyRef: row.signingKeyRef,
    keyVersion: row.keyVersion,
  };
}

type SignatureCheck =
  | "VALID"
  | "SIGNATURE_MISSING"
  | "WRONG_SIGNING_KEY"
  | "SIGNATURE_INVALID";

function checkSignature(row: AuditEventRow, key: ExpectedKey | null): SignatureCheck {
  if (!row.signature || row.signature.byteLength === 0) return "SIGNATURE_MISSING";
  if (
    !key ||
    !key.publicKeyPem ||
    row.signingKeyRef !== key.keyRef ||
    row.keyVersion !== key.keyVersion
  ) {
    return "WRONG_SIGNING_KEY";
  }
  const digest = computeAuditEventHash(auditHashInput(row));
  return verify(key.publicKeyPem, digest, Buffer.from(row.signature))
    ? "VALID"
    : "SIGNATURE_INVALID";
}

/** True iff the event's signature verifies under its org key. Bare boolean. */
export async function verifyAuditEventSignature(row: AuditEventRow): Promise<boolean> {
  try {
    return checkSignature(row, await expectedKeyFor(row.organizationId)) === "VALID";
  } catch {
    return false;
  }
}

export type AuditEventFailure =
  | "SEQUENCE_GAP"
  | "EVENT_HASH_MISMATCH"
  | "BROKEN_LINK"
  | "SIGNATURE_MISSING"
  | "WRONG_SIGNING_KEY"
  | "SIGNATURE_INVALID";

export interface AuditEventCheck {
  seq: number;
  eventId: string;
  failures: AuditEventFailure[];
}

export interface BrokenAuditEvent {
  /** Position the walker expected at this point (1-based). */
  position: number;
  seq: number;
  eventId: string;
  action: string;
  failures: AuditEventFailure[];
  expectedPreviousHash: string;
  storedPreviousHash: string;
  storedEventHash: string;
  recomputedEventHash: string;
}

export interface AuditChainVerificationReport {
  organizationId: string;
  valid: boolean;
  length: number;
  genesisHash: string;
  recomputedHeadHash: string;
  storedHead: { headHash: string; count: number } | null;
  storedHeadMatches: boolean;
  firstBrokenEvent: BrokenAuditEvent | null;
  events: AuditEventCheck[];
  anchor: AnchorCheck;
  verifiedAt: string;
}

/**
 * Walks an organisation's audit chain from genesis. For event i: seq === i;
 * previousHash === H(i-1) (recomputed fold); stored eventHash === hash of
 * its own fields; signature valid over that recomputed hash; then
 * H(i) = hash with previousHash := H(i-1). One REPEATABLE READ snapshot.
 */
export async function verifyAuditChain(
  organizationId: string,
): Promise<AuditChainVerificationReport> {
  const [rows, storedHead, anchor] = await prisma.$transaction(
    [
      prisma.auditEvent.findMany({
        where: { organizationId },
        select: AUDIT_EVENT_SELECT,
        orderBy: { seq: "asc" },
      }),
      prisma.auditHead.findUnique({
        where: { organizationId },
        select: { headHash: true, count: true },
      }),
      prisma.auditAnchor.findFirst({
        where: { organizationId },
        orderBy: [{ count: "desc" }, { timestamp: "desc" }],
      }),
    ],
    { isolationLevel: Prisma.TransactionIsolationLevel.RepeatableRead },
  );

  const key = await expectedKeyFor(organizationId);

  const folded: string[] = [GENESIS_HASH];
  const events: AuditEventCheck[] = [];
  let firstBrokenEvent: BrokenAuditEvent | null = null;

  rows.forEach((row, index) => {
    const position = index + 1;
    const expectedPrevious = folded[index]!;
    const failures: AuditEventFailure[] = [];

    if (row.seq !== position) failures.push("SEQUENCE_GAP");
    if (row.previousHash !== expectedPrevious) failures.push("BROKEN_LINK");

    const ownHash = computeAuditEventHash(auditHashInput(row)).toString("hex");
    if (row.eventHash !== ownHash) failures.push("EVENT_HASH_MISMATCH");

    const signature = checkSignature(row, key);
    if (signature !== "VALID") failures.push(signature);

    folded.push(
      computeAuditEventHash(auditHashInput(row, expectedPrevious)).toString("hex"),
    );
    events.push({ seq: row.seq, eventId: row.id, failures });

    if (failures.length > 0 && !firstBrokenEvent) {
      firstBrokenEvent = {
        position,
        seq: row.seq,
        eventId: row.id,
        action: row.action,
        failures,
        expectedPreviousHash: expectedPrevious,
        storedPreviousHash: row.previousHash,
        storedEventHash: row.eventHash,
        recomputedEventHash: ownHash,
      };
    }
  });

  const recomputedHeadHash = folded[rows.length]!;
  const storedHeadMatches = storedHead
    ? storedHead.count === rows.length && storedHead.headHash === recomputedHeadHash
    : rows.length === 0;

  const anchorCheck = checkAuditAnchor(anchor, organizationId, folded, key);

  const valid =
    firstBrokenEvent === null &&
    storedHeadMatches &&
    (anchorCheck.status === "VALID" || anchorCheck.status === "NONE");

  return {
    organizationId,
    valid,
    length: rows.length,
    genesisHash: GENESIS_HASH,
    recomputedHeadHash,
    storedHead,
    storedHeadMatches,
    firstBrokenEvent,
    events,
    anchor: anchorCheck,
    verifiedAt: new Date().toISOString(),
  };
}

function checkAuditAnchor(
  anchor: {
    id: string;
    headHash: string;
    count: number;
    signature: Uint8Array;
    signingKeyRef: string;
    keyVersion: number;
    timestamp: Date;
  } | null,
  organizationId: string,
  folded: string[],
  key: ExpectedKey | null,
): AnchorCheck {
  if (!anchor) return { status: "NONE" };

  const signatureValid =
    !!key?.publicKeyPem &&
    anchor.signingKeyRef === key.keyRef &&
    anchor.keyVersion === key.keyVersion &&
    anchor.signature.byteLength > 0 &&
    verify(
      key.publicKeyPem,
      computeAuditAnchorHash({
        organizationId,
        headHash: anchor.headHash,
        count: anchor.count,
        timestamp: anchor.timestamp,
        signingKeyRef: anchor.signingKeyRef,
        keyVersion: anchor.keyVersion,
      }),
      Buffer.from(anchor.signature),
    );

  const base = {
    anchorId: anchor.id,
    count: anchor.count,
    anchoredHeadHash: anchor.headHash,
    signatureValid,
    timestamp: anchor.timestamp.toISOString(),
  };

  if (!signatureValid) return { status: "SIGNATURE_INVALID", ...base };
  if (anchor.count > folded.length - 1) return { status: "COUNT_EXCEEDS_CHAIN", ...base };

  const recomputedHeadHashAtCount = folded[anchor.count]!;
  return {
    status: recomputedHeadHashAtCount === anchor.headHash ? "VALID" : "HEAD_MISMATCH",
    ...base,
    recomputedHeadHashAtCount,
  };
}
