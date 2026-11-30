import type { AuditAnchor, Prisma } from "@/generated/prisma/client";
import { prisma } from "@/lib/db";
import {
  CHAIN_TX_OPTIONS,
  requireOrgSigningKey,
  signDigest,
  toBytes,
} from "@/lib/chain/head";

import { appendAuditEventTx, lockAuditHead } from "./append";
import { computeAuditAnchorHash } from "./event-hash";
import { AUDIT_REASONS, systemActor, type AuditActor } from "./schema";

/**
 * Signs the current head of an organisation's audit chain.
 *
 * Same role as lib/chain's signChainHead: per-event signatures already make
 * every rewritten event fail, but only an anchor pins the chain LENGTH (so
 * deleting the newest events is caught) and gives an auditor one signed value
 * to keep outside the database.
 *
 * In one transaction holding the audit head lock: sign (org, head, count,
 * timestamp), insert the anchor, then append an AUDIT_ANCHOR_SIGN event. The
 * anchor covers the chain up to and including event `count`; the
 * AUDIT_ANCHOR_SIGN event is event `count + 1`. If the audit event cannot be
 * written, the anchor rolls back with it.
 *
 * Only the audit head is locked, so this cannot deadlock with record appends
 * (see the LOCK ORDER note in append.ts).
 */
export async function signAuditHead(
  organizationId: string,
  actor: AuditActor = systemActor(organizationId),
): Promise<AuditAnchor> {
  return prisma.$transaction(async (tx) => {
    const head = await lockAuditHead(tx, organizationId);
    return writeAuditAnchor(tx, organizationId, head, actor);
  }, CHAIN_TX_OPTIONS);
}

/**
 * Idempotent variant for the scheduled integrity job. Signs only if some
 * event other than the latest anchor's own AUDIT_ANCHOR_SIGN event has been
 * appended since that anchor. Returns null, writing nothing, when the audit
 * chain is empty or already covered.
 *
 * "Covered" is exact: the anchor at count N is followed by exactly one
 * event, its own AUDIT_ANCHOR_SIGN at seq N + 1. Anything more is new
 * activity and earns a new anchor. Decided under the audit head FOR UPDATE
 * lock, so racing jobs cannot both sign the same head.
 */
export async function signAuditHeadIfAdvanced(
  organizationId: string,
  actor: AuditActor = systemActor(organizationId),
): Promise<AuditAnchor | null> {
  return prisma.$transaction(async (tx) => {
    const rows = await tx.$queryRaw<Array<{ headHash: string; count: number }>>`
      SELECT "headHash", "count"
      FROM "audit_heads"
      WHERE "organizationId" = ${organizationId}::uuid
      FOR UPDATE
    `;
    const head = rows[0];
    if (!head || head.count === 0) return null;

    const latest = await tx.auditAnchor.findFirst({
      where: { organizationId },
      orderBy: [{ count: "desc" }, { timestamp: "desc" }],
      select: { count: true },
    });
    if (latest) {
      if (latest.count === head.count) return null;
      if (latest.count + 1 === head.count) {
        const tip = await tx.auditEvent.findUnique({
          where: { organizationId_seq: { organizationId, seq: head.count } },
          select: { action: true },
        });
        if (tip?.action === "AUDIT_ANCHOR_SIGN") return null;
      }
    }
    return writeAuditAnchor(tx, organizationId, head, actor);
  }, CHAIN_TX_OPTIONS);
}

async function writeAuditAnchor(
  tx: Prisma.TransactionClient,
  organizationId: string,
  head: { headHash: string; count: number },
  actor: AuditActor,
): Promise<AuditAnchor> {
  const key = await requireOrgSigningKey(tx, organizationId);
  const timestamp = new Date();
  const digest = computeAuditAnchorHash({
    organizationId,
    headHash: head.headHash,
    count: head.count,
    timestamp,
    signingKeyRef: key.keyRef,
    keyVersion: key.keyVersion,
  });
  const signature = await signDigest(key.keyRef, digest);
  const anchor = await tx.auditAnchor.create({
    data: {
      id: crypto.randomUUID(),
      organizationId,
      headHash: head.headHash,
      count: head.count,
      signature: toBytes(signature),
      signingKeyRef: key.keyRef,
      keyVersion: key.keyVersion,
      timestamp,
    },
  });

  await appendAuditEventTx(tx, {
    ...actor,
    action: "AUDIT_ANCHOR_SIGN",
    targetType: "AuditLog",
    targetId: organizationId,
    targetOrganizationId: organizationId,
    result: "SUCCESS",
    reason: AUDIT_REASONS.ANCHOR_SIGNED,
  });

  return anchor;
}
