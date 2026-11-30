import type { Prisma, SignedAnchor } from "@/generated/prisma/client";
import { appendAuditEventTx } from "@/lib/audit/append";
import { AUDIT_REASONS, systemActor, type AuditActor } from "@/lib/audit/schema";
import { prisma } from "@/lib/db";

import {
  CHAIN_TX_OPTIONS,
  lockChainHead,
  requireOrgSigningKey,
  type LockedHead,
  signDigest,
  toBytes,
} from "./head";
import { computeAnchorHash } from "./record-hash";

/**
 * Signs the current chain head, creating a SignedAnchor.
 *
 * ─── What the anchor defends against ──────────────────────────────────────
 *
 * A hash chain on its own detects edits but not rewrites. Hashing needs no
 * secret, so an attacker with write access to the database (a DBA, a stolen
 * owner credential, a restored-then-edited backup) can change record 2,
 * recompute record 2's hash, record 3's previousHash and hash, and so on to
 * the end, then update chain_heads. The chain is internally consistent again
 * and a pure hash walk passes.
 *
 * The anchor stops that. It is an Ed25519 signature, made by the org key
 * inside the KMS, over (organizationId, headHash, count, timestamp). To make
 * a rewritten chain match an existing anchor, the attacker has to either:
 *
 *   - find a different chain with the same head hash (a SHA-256 second
 *     preimage), or
 *   - sign a new anchor over the forged head, which needs the private key.
 *
 * The private key never leaves the KMS: `KmsProvider` has no getPrivateKey,
 * and `sign()` takes a digest in and returns a signature. Database access
 * does not give the attacker that key. Per-record signatures already make
 * each rewritten record fail on its own. The anchor adds two things they
 * cannot: it pins the chain LENGTH (deleting the newest N records leaves a
 * shorter chain that is otherwise perfectly valid), and it gives an auditor
 * one signed value to compare against a copy kept outside the database.
 *
 * Anchors are inserted fully formed and are strictly append-only (trigger).
 * There is no write-once UPDATE path here either.
 *
 * Takes the head lock so the anchor is ordered against concurrent appends:
 * the (headHash, count) it signs is exactly a committed chain state.
 *
 * Audited in the same transaction (RECORD_CHAIN_ANCHOR_SIGN), after the
 * record head lock: lock order record head first, audit head second. No
 * anchor commits without its audit event. `actor` defaults to SYSTEM.
 */
export async function signChainHead(
  organizationId: string,
  actor: AuditActor = systemActor(organizationId),
): Promise<SignedAnchor> {
  return prisma.$transaction(async (tx) => {
    const head = await lockChainHead(tx, organizationId);
    return writeChainAnchor(tx, organizationId, head, actor);
  }, CHAIN_TX_OPTIONS);
}

/**
 * Idempotent variant for the scheduled integrity job: signs an anchor only
 * if the chain has advanced past the latest anchor. Returns null (writing
 * nothing, not even a genesis head or an audit event) when there are no
 * records yet or the latest anchor already covers the current head.
 *
 * The decision is made under the same chain-head FOR UPDATE lock that
 * signChainHead takes, so two jobs racing each other produce one anchor and
 * one no-op, never two anchors over the same head.
 */
export async function signChainHeadIfAdvanced(
  organizationId: string,
  actor: AuditActor = systemActor(organizationId),
): Promise<SignedAnchor | null> {
  return prisma.$transaction(async (tx) => {
    const rows = await tx.$queryRaw<LockedHead[]>`
      SELECT "headHash", "count"
      FROM "chain_heads"
      WHERE "organizationId" = ${organizationId}::uuid
      FOR UPDATE
    `;
    const head = rows[0];
    if (!head || head.count === 0) return null;

    const latest = await tx.signedAnchor.findFirst({
      where: { organizationId },
      orderBy: [{ count: "desc" }, { timestamp: "desc" }],
      select: { count: true, headHash: true },
    });
    if (latest && latest.count === head.count && latest.headHash === head.headHash) {
      return null;
    }
    return writeChainAnchor(tx, organizationId, head, actor);
  }, CHAIN_TX_OPTIONS);
}

/** Signs and inserts the anchor, then its audit event. Caller holds the head lock. */
async function writeChainAnchor(
  tx: Prisma.TransactionClient,
  organizationId: string,
  head: LockedHead,
  actor: AuditActor,
): Promise<SignedAnchor> {
  const key = await requireOrgSigningKey(tx, organizationId);
  const timestamp = new Date();

  const digest = computeAnchorHash({
    organizationId,
    headHash: head.headHash,
    count: head.count,
    timestamp,
    signingKeyRef: key.keyRef,
    keyVersion: key.keyVersion,
  });

  const signature = await signDigest(key.keyRef, digest);

  const anchor = await tx.signedAnchor.create({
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
    action: "RECORD_CHAIN_ANCHOR_SIGN",
    targetType: "RecordChain",
    targetId: organizationId,
    targetOrganizationId: organizationId,
    result: "SUCCESS",
    reason: AUDIT_REASONS.ANCHOR_SIGNED,
  });

  return anchor;
}
