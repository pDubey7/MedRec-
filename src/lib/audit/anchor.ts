import type { AuditAnchor } from "@/generated/prisma/client";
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
  }, CHAIN_TX_OPTIONS);
}
