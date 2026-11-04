import type { MedicalRecord } from "@/generated/prisma/client";
import type { RecordType, Role } from "@/generated/prisma/enums";
import { appendAuditEventTx } from "@/lib/audit/append";
import type { Purpose } from "@/lib/authz";
import { prisma } from "@/lib/db";
import { computeContentHash } from "@/lib/records/content-hash";

import {
  CHAIN_TX_OPTIONS,
  ChainError,
  lockChainHead,
  requireOrgSigningKey,
  signDigest,
  toBytes,
} from "./head";
import { computeRecordHash } from "./record-hash";

/**
 * Appending a record to its organisation's chain: compute before insert.
 *
 * One transaction does all of the following, in this order:
 *
 *   1. SELECT ... FOR UPDATE the org's chain head (see `lockChainHead`).
 *   2. Read the org's signing key reference.
 *   3. Fix the timestamp, now that this append is next in line, so
 *      timestamps along a chain follow chain order on a single clock.
 *   4. previousHash = the locked head's hash (GENESIS_HASH for record 1).
 *   5. recordHash = sha256(canonicalize(preimage)), then sign it via the KMS.
 *   6. INSERT the complete row: chained, hashed and signed.
 *   7. Advance the head to (recordHash, count + 1).
 *   8. Append the RECORD_CREATE / RECORD_AMEND audit event (lib/audit), which
 *      locks the org's AUDIT head. Lock order is fixed: record chain head
 *      first, audit head second (see lib/audit/append.ts).
 *
 * If any step throws, the transaction rolls back and nothing is written,
 * including when only the audit write fails: a record cannot commit without
 * its audit event (design decision C). The
 * row is never visible to another session before COMMIT, so there is no
 * point at which a record exists unsigned or unchained. That is why there is
 * no insert-then-sign path, and the schema makes those columns NOT NULL.
 *
 * Cost: appends for one org are serialised on the head lock, with a KMS sign
 * call inside the critical section. Correctness over throughput, by design.
 * Different organisations do not contend.
 */

/** Everything about a record that is fixed before it joins the chain. */
export interface UnchainedRecord {
  id: string;
  patientId: string;
  organizationId: string;
  doctorId: string;
  createdBy: string;
  version: number;
  recordType: RecordType;
  previousVersionId: string | null;
  encryptedPayload: Buffer;
  wrappedDek: Buffer;
  iv: Buffer;
  authTag: Buffer;
}

/**
 * Who is writing, and under which access decision. Required: there is no
 * way to call the record insert path without supplying its audit event.
 * `purpose` / `policy` / `reason` are null when the caller is not an HTTP
 * request (a script or job); the event is still written.
 */
export interface RecordAuditContext {
  action: "RECORD_CREATE" | "RECORD_AMEND";
  actor: { id: string; role: Role; organizationId: string | null };
  purpose: Purpose | null;
  policy: string | null;
  reason: string | null;
}

export async function appendSignedRecord(
  record: UnchainedRecord,
  audit: RecordAuditContext,
): Promise<MedicalRecord> {
  return prisma.$transaction(async (tx) => {
    const head = await lockChainHead(tx, record.organizationId);
    const key = await requireOrgSigningKey(tx, record.organizationId);

    const timestamp = new Date();
    const chainSeq = head.count + 1;
    const previousHash = head.headHash;

    const contentHash = computeContentHash({
      recordId: record.id,
      patientId: record.patientId,
      organizationId: record.organizationId,
      doctorId: record.doctorId,
      version: record.version,
      timestamp,
      encryptedPayload: record.encryptedPayload,
    });

    const recordHash = computeRecordHash({
      recordId: record.id,
      patientId: record.patientId,
      organizationId: record.organizationId,
      doctorId: record.doctorId,
      createdBy: record.createdBy,
      recordType: record.recordType,
      version: record.version,
      previousVersionId: record.previousVersionId,
      encryptedPayload: record.encryptedPayload,
      wrappedDek: record.wrappedDek,
      iv: record.iv,
      authTag: record.authTag,
      previousHash,
      timestamp,
      signingKeyRef: key.keyRef,
      keyVersion: key.keyVersion,
    });

    const signature = await signDigest(key.keyRef, recordHash);
    const recordHashHex = recordHash.toString("hex");

    const row = await tx.medicalRecord.create({
      data: {
        id: record.id,
        patientId: record.patientId,
        organizationId: record.organizationId,
        doctorId: record.doctorId,
        version: record.version,
        recordType: record.recordType,
        encryptedPayload: toBytes(record.encryptedPayload),
        wrappedDek: toBytes(record.wrappedDek),
        iv: toBytes(record.iv),
        authTag: toBytes(record.authTag),
        contentHash,
        chainSeq,
        previousHash,
        recordHash: recordHashHex,
        signature: toBytes(signature),
        signingKeyRef: key.keyRef,
        keyVersion: key.keyVersion,
        previousVersionId: record.previousVersionId,
        timestamp,
        createdBy: record.createdBy,
      },
    });

    // Compare-and-set on the count we locked. Under the lock this always
    // matches; the WHERE clause makes a lost lock fail loudly instead of
    // silently skipping a position.
    const advanced = await tx.chainHead.updateMany({
      where: { organizationId: record.organizationId, count: head.count },
      data: { headHash: recordHashHex, count: chainSeq, updatedAt: timestamp },
    });
    if (advanced.count !== 1) {
      throw new ChainError(
        `Chain head for ${record.organizationId} moved while locked`,
        "HEAD_INVARIANT",
      );
    }

    // Audit head SECOND (lock order). The event names the record id only:
    // no payload, no patient identifier.
    await appendAuditEventTx(tx, {
      actorUserId: audit.actor.id,
      actorRole: audit.actor.role,
      actorOrganizationId: audit.actor.organizationId,
      action: audit.action,
      targetType: "MedicalRecord",
      targetId: record.id,
      targetOrganizationId: record.organizationId,
      result: "SUCCESS",
      purpose: audit.purpose,
      policy: audit.policy,
      reason: audit.reason,
    });

    return row;
  }, CHAIN_TX_OPTIONS);
}
