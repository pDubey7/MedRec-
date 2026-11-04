import { prisma } from "@/lib/db";

/**
 * One page of an organisation's audit chain, newest first.
 *
 * PHI-free by construction: the columns selected here are the closed event
 * shape plus chain metadata. Signatures are returned hex-encoded so a client
 * can re-verify offline against the org public key.
 *
 * Cursor pagination on `seq` (stable, unique per org, never reused).
 */

export const AUDIT_PAGE_MAX = 200;
export const AUDIT_PAGE_DEFAULT = 50;

export interface AuditEventView {
  id: string;
  seq: number;
  organizationId: string;
  actorUserId: string | null;
  actorRole: string;
  action: string;
  targetType: string | null;
  targetId: string | null;
  result: string;
  purpose: string | null;
  policy: string | null;
  reason: string | null;
  timestamp: string;
  previousHash: string;
  eventHash: string;
  signature: string;
  signingKeyRef: string;
  keyVersion: number;
}

export interface AuditPage {
  events: AuditEventView[];
  /** Pass as `before` to fetch the next (older) page; null on the last page. */
  nextCursor: number | null;
  /** Total events in this organisation's chain. */
  total: number;
}

export async function listAuditEvents(params: {
  organizationId: string;
  before?: number | null;
  limit?: number;
}): Promise<AuditPage> {
  const limit = Math.min(Math.max(params.limit ?? AUDIT_PAGE_DEFAULT, 1), AUDIT_PAGE_MAX);
  const where = {
    organizationId: params.organizationId,
    ...(params.before ? { seq: { lt: params.before } } : {}),
  };

  const [rows, total] = await prisma.$transaction([
    prisma.auditEvent.findMany({
      where,
      orderBy: { seq: "desc" },
      take: limit + 1,
    }),
    prisma.auditEvent.count({ where: { organizationId: params.organizationId } }),
  ]);

  const page = rows.slice(0, limit);
  return {
    events: page.map((row) => ({
      id: row.id,
      seq: row.seq,
      organizationId: row.organizationId,
      actorUserId: row.actorUserId,
      actorRole: row.actorRole,
      action: row.action,
      targetType: row.targetType,
      targetId: row.targetId,
      result: row.result,
      purpose: row.purpose,
      policy: row.policy,
      reason: row.reason,
      timestamp: row.timestamp.toISOString(),
      previousHash: row.previousHash,
      eventHash: row.eventHash,
      signature: Buffer.from(row.signature).toString("hex"),
      signingKeyRef: row.signingKeyRef,
      keyVersion: row.keyVersion,
    })),
    nextCursor: rows.length > limit ? page.at(-1)!.seq : null,
    total,
  };
}
