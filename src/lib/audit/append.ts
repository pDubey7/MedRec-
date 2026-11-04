import type { Prisma } from "@/generated/prisma/client";
import { prisma } from "@/lib/db";
// Imported from the individual chain modules, not the lib/chain barrel:
// lib/chain/append.ts and lib/chain/anchor.ts import THIS module to write
// their audit events in-transaction, so going through the barrel would make
// an import cycle.
import {
  CHAIN_TX_OPTIONS,
  requireOrgSigningKey,
  signDigest,
  toBytes,
} from "@/lib/chain/head";
import { GENESIS_HASH } from "@/lib/chain/record-hash";

import { computeAuditEventHash } from "./event-hash";
import { normalizeAuditEvent, type AuditEventInput } from "./schema";

/**
 * Writing an audit event: compute before insert, exactly like the record
 * chain (lib/chain/append.ts).
 *
 * In one transaction:
 *
 *   1. Validate the event against the closed, PHI-free schema.
 *   2. Resolve its organisation (below). Unresolvable -> unattributed store.
 *   3. SELECT ... FOR UPDATE the org's audit_heads row.
 *   4. Read the org signing key reference. No key -> throw; never unsigned.
 *   5. Fix the timestamp under the lock.
 *   6. previousHash = locked head hash (GENESIS_HASH for event 1).
 *   7. eventHash = sha256(canonicalize(preimage)); sign it via the KMS.
 *   8. INSERT the complete row; advance the head (compare-and-set).
 *
 * Any failure rolls the whole transaction back and surfaces as an
 * AuditWriteError. When the caller passed its own transaction (createRecord,
 * amendRecord, signChainHead), that means the caller's insert rolls back too:
 * the operation cannot commit without its audit trail.
 *
 * ─── LOCK ORDER (deadlock freedom) ────────────────────────────────────────
 *
 *   record chain head (chain_heads)  FIRST
 *   audit head        (audit_heads)  SECOND
 *
 * Every code path that holds both takes them in that order: appendSignedRecord
 * and signChainHead lock chain_heads, do their work, then call
 * appendAuditEventTx, which locks audit_heads. No path locks audit_heads and
 * then chain_heads: recordAuditEvent and signAuditHead only ever take
 * audit_heads. With a single global order there is no cycle in the wait-for
 * graph, so creates racing reads cannot deadlock. The audit lock is taken
 * LAST, after the record INSERT, so it is held for as short a time as
 * possible. Tested live in audit.test.ts ("lock order").
 *
 * ─── ORGANISATION RESOLUTION (design decision B) ──────────────────────────
 *
 * One audit chain per organisation. An event joins the chain of, in order:
 *
 *   1. the TARGET's organisation (the custodian: a read of org A's record
 *      lands in org A's log, whoever the reader is), else
 *   2. the ACTOR's organisation,
 *
 * whichever exists first. If neither exists (no session; an unknown email;
 * a patient - patients belong to no organisation - acting on something with
 * no owning organisation, such as their own profile), there is no key to sign
 * with. Such events are written to `audit_unattributed_events`: same closed
 * PHI-free shape, append-only by trigger, but unsigned and unchained. They
 * are never dropped and never put in a keyless chain. This is a judgement
 * call and the unattributed store is tamper-resistant only, not
 * tamper-evident.
 *
 * An org that EXISTS but has no signing key is not "unresolved": the write
 * fails closed, exactly as appendSignedRecord refuses an unsigned record.
 */

export class AuditWriteError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "AuditWriteError";
  }
}

export type AuditWriteResult =
  | { kind: "CHAINED"; id: string; organizationId: string; seq: number }
  | { kind: "UNATTRIBUTED"; id: string };

interface LockedAuditHead {
  headHash: string;
  count: number;
}

/**
 * Locks an organisation's audit head for the rest of the transaction.
 * Insert-if-absent then FOR UPDATE, as lockChainHead does for records.
 */
export async function lockAuditHead(
  tx: Prisma.TransactionClient,
  organizationId: string,
): Promise<LockedAuditHead> {
  await tx.$executeRaw`
    INSERT INTO "audit_heads" ("organizationId", "headHash", "count", "updatedAt")
    VALUES (${organizationId}::uuid, ${GENESIS_HASH}, 0, now())
    ON CONFLICT ("organizationId") DO NOTHING
  `;
  const rows = await tx.$queryRaw<LockedAuditHead[]>`
    SELECT "headHash", "count"
    FROM "audit_heads"
    WHERE "organizationId" = ${organizationId}::uuid
    FOR UPDATE
  `;
  const head = rows[0];
  if (!head) {
    throw new AuditWriteError(`Audit head for ${organizationId} could not be locked`);
  }
  return head;
}

async function resolveOrganization(
  tx: Prisma.TransactionClient,
  candidates: ReadonlyArray<string | null>,
): Promise<string | null> {
  const ids = candidates.filter((id): id is string => id !== null);
  if (ids.length === 0) return null;
  const found = await tx.organization.findMany({
    where: { id: { in: ids } },
    select: { id: true },
  });
  const existing = new Set(found.map((org) => org.id));
  return ids.find((id) => existing.has(id)) ?? null;
}

/**
 * Appends one audit event inside the caller's transaction.
 *
 * Callers that also hold the record chain head must already hold it: see
 * LOCK ORDER above.
 */
export async function appendAuditEventTx(
  tx: Prisma.TransactionClient,
  input: AuditEventInput,
): Promise<AuditWriteResult> {
  try {
    const event = normalizeAuditEvent(input);
    const eventId = crypto.randomUUID();

    const organizationId = await resolveOrganization(tx, [
      event.targetOrganizationId,
      event.actorOrganizationId,
    ]);

    const fields = {
      actorUserId: event.actorUserId,
      actorRole: event.actorRole,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId,
      result: event.result,
      purpose: event.purpose,
      policy: event.policy,
      reason: event.reason,
    };

    if (organizationId === null) {
      await tx.unattributedAuditEvent.create({
        data: { id: eventId, ...fields, timestamp: new Date() },
        select: { id: true },
      });
      return { kind: "UNATTRIBUTED", id: eventId };
    }

    const head = await lockAuditHead(tx, organizationId);
    const key = await requireOrgSigningKey(tx, organizationId);
    const timestamp = new Date();
    const seq = head.count + 1;
    const previousHash = head.headHash;

    const eventHash = computeAuditEventHash({
      eventId,
      organizationId,
      seq,
      ...fields,
      timestamp,
      previousHash,
      signingKeyRef: key.keyRef,
      keyVersion: key.keyVersion,
    });
    const signature = await signDigest(key.keyRef, eventHash);
    const eventHashHex = eventHash.toString("hex");

    await tx.auditEvent.create({
      data: {
        id: eventId,
        organizationId,
        seq,
        ...fields,
        timestamp,
        previousHash,
        eventHash: eventHashHex,
        signature: toBytes(signature),
        signingKeyRef: key.keyRef,
        keyVersion: key.keyVersion,
      },
      select: { id: true },
    });

    const advanced = await tx.auditHead.updateMany({
      where: { organizationId, count: head.count },
      data: { headHash: eventHashHex, count: seq, updatedAt: timestamp },
    });
    if (advanced.count !== 1) {
      throw new AuditWriteError(`Audit head for ${organizationId} moved while locked`);
    }

    return { kind: "CHAINED", id: eventId, organizationId, seq };
  } catch (error) {
    if (error instanceof AuditWriteError) throw error;
    // The cause is kept for server logs. Its message never reaches a client.
    throw new AuditWriteError("Audit event could not be written", { cause: error });
  }
}

/**
 * Writes one audit event in its own transaction and returns once it is
 * COMMITTED. A caller about to release data awaits this first: if it throws,
 * the caller must fail the request and release nothing (decision C).
 */
export async function recordAuditEvent(
  input: AuditEventInput,
): Promise<AuditWriteResult> {
  try {
    return await prisma.$transaction(
      (tx) => appendAuditEventTx(tx, input),
      CHAIN_TX_OPTIONS,
    );
  } catch (error) {
    if (error instanceof AuditWriteError) throw error;
    throw new AuditWriteError("Audit event could not be written", { cause: error });
  }
}
