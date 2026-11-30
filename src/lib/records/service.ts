import type { MedicalRecord } from "@/generated/prisma/client";
import type { RecordType } from "@/generated/prisma/enums";
import { evaluate, resolveRelationship, type Purpose } from "@/lib/authz";
import {
  canonicalize,
  DecryptionError,
  decryptRecord,
  deserialize,
  encryptRecord,
  serialize,
  type EncryptedRecord,
} from "@/lib/crypto";
import {
  actorOf,
  AUDIT_REASONS,
  recordAuditEvent,
  uuidOrNull,
  type ServiceAuditContext,
} from "@/lib/audit";
import {
  appendSignedRecord,
  computeRecordHashHex,
  verifyRecordSignature,
  type ChainRecordRow,
} from "@/lib/chain";
import { prisma } from "@/lib/db";

import { verifyContentHash } from "./content-hash";
import { clinicalPayloadSchema, type ClinicalPayload } from "./schemas";
import type {
  AccessDecisionEvent,
  GetRecordResult,
  RecordActor,
  RecordMetadata,
} from "./types";

/**
 * The medical record service.
 *
 * ─── Append-only, by construction (project invariant 7) ───────────────────
 *
 * Read the exports: `createRecord`, `amendRecord`, `getRecord`,
 * `listVersions`, `verifyStoredContentHash`. There is no `updateRecord`, and
 * more importantly **there is no argument anywhere that names a record to
 * change**. `amendRecord` takes a record id, but only to read it as the
 * predecessor — the write it performs is a fresh INSERT.
 *
 * That is what "unexpressible" means here: you cannot phrase an in-place
 * clinical edit in this API, even incorrectly. Three further layers back it up:
 *
 *   • `prisma.medicalRecord.update`/`updateMany`/`delete` are never called in
 *     this file or in lib/chain. A test asserts that statically, so adding one
 *     fails CI. The only INSERT lives in `lib/chain/append.ts`.
 *   • The payload is sealed with the row's own id as AES-GCM additional
 *     authenticated data, so ciphertext cannot be transplanted between rows.
 *   • A Postgres trigger rejects UPDATE of any clinical or identity column and
 *     rejects DELETE outright — raw SQL cannot get around it either.
 *
 * ─── Tamper-evidence ──────────────────────────────────────────────────────
 *
 * Both write paths hand the sealed record to `appendSignedRecord`, which
 * hashes, chains and signs it BEFORE the insert, in one transaction that holds
 * the org's chain-head lock. A record is never observable unsigned.
 *
 * ─── Audit (lib/audit) ────────────────────────────────────────────────────
 *
 * createRecord / amendRecord write their RECORD_CREATE / RECORD_AMEND audit
 * event inside that same transaction, so neither can commit without it.
 * getRecord commits its RECORD_READ event (ALLOW, DENY, or FAILURE for a row
 * that fails its integrity checks) BEFORE it decrypts anything; if the audit
 * write fails it throws and discloses nothing. Every caller of the service
 * gets this, not only the HTTP routes.
 *
 * ─── What is encrypted ────────────────────────────────────────────────────
 *
 * Only the clinical payload. Routing metadata (patient, org, doctor, type,
 * version, timestamp, content hash) stays plaintext so that the database can
 * filter and join, and — the important part — so that `guard()` can make an
 * authorisation decision *without decrypting anything*.
 */

/** Columns safe to hand back. Excludes ciphertext and the wrapped DEK. */
const METADATA_SELECT = {
  id: true,
  patientId: true,
  organizationId: true,
  doctorId: true,
  version: true,
  recordType: true,
  contentHash: true,
  chainSeq: true,
  previousHash: true,
  recordHash: true,
  signature: true,
  signingKeyRef: true,
  keyVersion: true,
  previousVersionId: true,
  timestamp: true,
  createdBy: true,
} as const;

type MetadataRow = Pick<MedicalRecord, keyof typeof METADATA_SELECT>;

function toMetadata(row: MetadataRow): RecordMetadata {
  return {
    id: row.id,
    patientId: row.patientId,
    organizationId: row.organizationId,
    doctorId: row.doctorId,
    version: row.version,
    recordType: row.recordType,
    contentHash: row.contentHash,
    chainSeq: row.chainSeq,
    previousHash: row.previousHash,
    recordHash: row.recordHash,
    // Bytes -> hex so the metadata object stays JSON-safe.
    signature: Buffer.from(row.signature).toString("hex"),
    signingKeyRef: row.signingKeyRef,
    keyVersion: row.keyVersion,
    previousVersionId: row.previousVersionId,
    timestamp: row.timestamp,
    createdBy: row.createdBy,
  };
}

export class RecordError extends Error {
  constructor(
    message: string,
    readonly code:
      | "PATIENT_NOT_FOUND"
      | "RECORD_NOT_FOUND"
      | "NOT_LATEST_VERSION"
      | "NO_ORGANIZATION",
  ) {
    super(message);
    this.name = "RecordError";
  }
}

/**
 * Seals a clinical payload and splits it into the stored columns.
 *
 * The DEK is generated, used and dropped inside `encryptRecord`; it is never
 * returned here, and nothing in this module can reach it.
 */
async function sealPayload(
  recordId: string,
  payload: ClinicalPayload,
): Promise<{
  encryptedPayload: Buffer;
  wrappedDek: Buffer;
  iv: Buffer;
  authTag: Buffer;
}> {
  // Canonical form, so the same payload always seals from identical plaintext.
  const plaintext = canonicalize(payload);

  const envelope = await encryptRecord(plaintext, {
    // Binds this ciphertext to this row. A payload lifted onto another record
    // fails to decrypt, which is what closes the transplant path.
    aad: recordId,
  });

  const parts = deserialize(envelope.payload);

  return {
    encryptedPayload: parts.ciphertext,
    // The wrapped DEK is an opaque KMS token; stored as its UTF-8 bytes so the
    // KMS wrap format stays entirely lib/crypto's business.
    wrappedDek: Buffer.from(envelope.wrappedDek, "utf8"),
    iv: parts.iv,
    authTag: parts.authTag,
  };
}

/** Reassembles the stored columns and decrypts. */
async function openPayload(row: {
  id: string;
  encryptedPayload: Uint8Array;
  wrappedDek: Uint8Array;
  iv: Uint8Array;
  authTag: Uint8Array;
}): Promise<ClinicalPayload> {
  const envelope: EncryptedRecord = {
    version: "v1",
    wrappedDek: Buffer.from(row.wrappedDek).toString("utf8"),
    payload: serialize({
      ciphertext: Buffer.from(row.encryptedPayload),
      iv: Buffer.from(row.iv),
      authTag: Buffer.from(row.authTag),
    }),
  };

  const plaintext = await decryptRecord(envelope, { aad: row.id });

  // Re-validate after decryption: the shape is only as trustworthy as the row.
  return clinicalPayloadSchema.parse(JSON.parse(plaintext.toString("utf8")));
}

export interface CreateRecordParams {
  actor: RecordActor;
  patientId: string;
  recordType: RecordType;
  payload: ClinicalPayload;
  /**
   * The admitting access decision, from guard(). Omitted by non-HTTP callers
   * (scripts, tests); the audit event is written either way, with null
   * purpose/policy/reason.
   */
  audit?: ServiceAuditContext;
}

/**
 * Writes version 1 of a new record.
 *
 * The row id is generated here rather than by the database, because it is
 * needed as AAD before the ciphertext exists. The row is chained and signed
 * before it is inserted (see lib/chain/append.ts).
 */
export async function createRecord(
  params: CreateRecordParams,
): Promise<RecordMetadata> {
  const { actor, patientId, recordType, payload, audit } = params;

  if (!actor.organizationId) {
    throw new RecordError(
      "The author must belong to an organization",
      "NO_ORGANIZATION",
    );
  }

  const patient = await prisma.patientProfile.findUnique({
    where: { id: patientId },
    select: { id: true },
  });
  if (!patient) {
    throw new RecordError("Patient not found", "PATIENT_NOT_FOUND");
  }

  const recordId = crypto.randomUUID();
  // Sealing (KMS data-key generation + AES-GCM) happens before the chain lock
  // is taken, so the serialised section holds only hashing, one KMS sign and
  // the INSERT. The timestamp and contentHash are fixed inside the lock.
  const sealed = await sealPayload(recordId, payload);

  const row = await appendSignedRecord(
    {
      id: recordId,
      patientId,
      organizationId: actor.organizationId,
      doctorId: actor.id,
      createdBy: actor.id,
      version: 1,
      recordType,
      previousVersionId: null,
      ...sealed,
    },
    {
      action: "RECORD_CREATE",
      actor,
      purpose: audit?.purpose ?? null,
      policy: audit?.policy ?? null,
      reason: audit?.reason ?? null,
    },
  );
  // The transaction (record + audit event) has committed.
  audit?.markCommitted();

  return toMetadata(row);
}

export interface AmendRecordParams {
  actor: RecordActor;
  recordId: string;
  payload: ClinicalPayload;
  /** As for createRecord. */
  audit?: ServiceAuditContext;
}

/**
 * Supersedes a record with a new version.
 *
 * Nothing about the predecessor changes — it is read, not written. The new row
 * carries `version + 1` and points back through `previousVersionId`, so the
 * full history stays independently readable and byte-identical to what was
 * originally stored.
 */
export async function amendRecord(
  params: AmendRecordParams,
): Promise<RecordMetadata> {
  const { actor, recordId, payload, audit } = params;

  if (!actor.organizationId) {
    throw new RecordError(
      "The author must belong to an organization",
      "NO_ORGANIZATION",
    );
  }

  const previous = await prisma.medicalRecord.findUnique({
    where: { id: recordId },
    select: {
      id: true,
      patientId: true,
      recordType: true,
      version: true,
      nextVersion: { select: { id: true } },
    },
  });

  if (!previous) {
    throw new RecordError("Record not found", "RECORD_NOT_FOUND");
  }

  // The unique index on previousVersionId would reject this anyway; failing
  // here gives a usable error instead of a constraint violation.
  if (previous.nextVersion) {
    throw new RecordError(
      `Record ${recordId} has already been superseded by ${previous.nextVersion.id}; amend the latest version instead`,
      "NOT_LATEST_VERSION",
    );
  }

  const newId = crypto.randomUUID();
  const sealed = await sealPayload(newId, payload);

  // The amendment joins the AUTHOR's organisation chain, like any new record.
  // The version link (previousVersionId) and the chain link (previousHash) are
  // independent: one tracks a document's history, the other the org's log.
  const row = await appendSignedRecord(
    {
      id: newId,
      patientId: previous.patientId,
      organizationId: actor.organizationId,
      doctorId: actor.id,
      createdBy: actor.id,
      version: previous.version + 1,
      recordType: previous.recordType,
      previousVersionId: previous.id,
      ...sealed,
    },
    {
      action: "RECORD_AMEND",
      actor,
      purpose: audit?.purpose ?? null,
      policy: audit?.policy ?? null,
      reason: audit?.reason ?? null,
    },
  );
  audit?.markCommitted();

  return toMetadata(row);
}

export interface GetRecordParams {
  actor: RecordActor;
  recordId: string;
  purpose: Purpose;
  /**
   * Told when this call's RECORD_READ event has been committed, so an HTTP
   * caller's guard does not write a second event for the same request.
   */
  audit?: Pick<ServiceAuditContext, "markCommitted">;
}

/**
 * Reads and decrypts a record, gated by the same ABAC evaluation `guard()`
 * performs.
 *
 * The check is repeated here on purpose. Route handlers are guarded, but the
 * service is also reachable from jobs, scripts and future callers, and
 * decryption is the operation that actually discloses clinical data — so the
 * policy runs at the point of disclosure, not only at the edge.
 *
 * Authorisation runs before decryption, and a denial returns no record at all,
 * so a refusal never confirms whether a record exists.
 *
 * Exactly one RECORD_READ audit event per call, committed before anything is
 * returned or decrypted (design decision C): DENY on refusal, FAILURE if the
 * row fails its integrity checks (content hash, recomputed record hash, Ed25519
 * signature; then DecryptionError is thrown, exactly as for a failed
 * decryption), ALLOW before decryption. If the audit write fails, this throws
 * AuditWriteError and no clinical data leaves the service.
 */
export async function getRecord(
  params: GetRecordParams,
): Promise<GetRecordResult> {
  const { actor, recordId, purpose, audit } = params;

  const row = await prisma.medicalRecord.findUnique({
    where: { id: recordId },
    select: {
      ...METADATA_SELECT,
      encryptedPayload: true,
      wrappedDek: true,
      iv: true,
      authTag: true,
    },
  });

  // A missing record is evaluated as a denial against the requested id so that
  // "does not exist" and "not permitted" are indistinguishable to the caller.
  const patientId = row?.patientId;

  const relationship = await resolveRelationship(
    { id: actor.id, role: actor.role, organizationId: actor.organizationId },
    patientId,
  );

  const authz = evaluate({
    user: { id: actor.id, role: actor.role, organizationId: actor.organizationId },
    action: "read",
    resource: {
      type: "MedicalRecord",
      id: recordId,
      ...(patientId === undefined ? {} : { patientId }),
      ...(row === null ? {} : { organizationId: row.organizationId }),
      // Consent is scoped by record type (lib/authz consent policy).
      ...(row === null ? {} : { recordType: row.recordType }),
    },
    purpose,
    relationship,
  });

  const event: AccessDecisionEvent = {
    actorId: actor.id,
    actorRole: actor.role,
    action: "read",
    resourceType: "MedicalRecord",
    resourceId: recordId,
    patientId: patientId ?? "(unknown)",
    purpose,
    decision: authz.decision,
    policy: authz.policy,
    reason: authz.reason,
    occurredAt: new Date(),
  };

  // PHI-free: the record id and routing ids only. No patient id, no payload.
  const auditEvent = {
    ...actorOf(actor),
    action: "RECORD_READ" as const,
    targetType: "MedicalRecord" as const,
    targetId: uuidOrNull(recordId),
    targetOrganizationId: row?.organizationId ?? null,
    purpose,
    policy: authz.policy,
    reason: authz.reason,
  };

  if (authz.decision === "DENY" || !row) {
    await recordAuditEvent({ ...auditEvent, result: "DENY" });
    audit?.markCommitted();
    return { allowed: false, authz, event };
  }

  // Integrity is checked before anything is decrypted, so a tampered row is
  // refused rather than silently trusted. Three checks, all on the row's own
  // stored fields, none needing the DEK:
  //
  //   1. contentHash   (unsigned, payload header; prompt 3)
  //   2. recordHash    recomputed from the row and compared with the stored
  //                    column (cheap; catches a field edit outright)
  //   3. signature     Ed25519 under the org key, verified over the RECOMPUTED
  //                    record hash. This is the check an attacker who can
  //                    rewrite the row and recompute (1) and (2) cannot pass.
  //
  // Any failure is audited as FAILURE and surfaces as the same bare
  // DecryptionError a failed decryption throws (invariant 3): a caller cannot
  // tell "tampered" from "undecryptable", nor which check failed. The record
  // id and the reason are in the audit event, which is where operators look.
  if (!(await passesIntegrityChecks(row))) {
    await recordAuditEvent({
      ...auditEvent,
      result: "FAILURE",
      reason: AUDIT_REASONS.INTEGRITY_FAILURE,
    });
    audit?.markCommitted();
    throw new DecryptionError();
  }

  // FAIL-CLOSED: the ALLOW event is durably committed before decryption.
  // If this throws, nothing below runs and no plaintext exists.
  await recordAuditEvent({ ...auditEvent, result: "ALLOW" });
  audit?.markCommitted();

  return {
    allowed: true,
    record: toMetadata(row),
    payload: await openPayload(row),
    authz,
    event,
  };
}

/**
 * The pre-decryption integrity checks for getRecord. A bare boolean on
 * purpose: which check failed is never reported to the caller.
 *
 * Does NOT re-walk the chain (previousHash is not compared with the
 * predecessor's record hash here); that is verifyChain's job. The signature
 * does cover previousHash, so it cannot be edited without failing check 3.
 */
async function passesIntegrityChecks(
  // The CHAIN_RECORD_SELECT columns (everything the record hash and signature
  // cover), plus contentHash.
  row: ChainRecordRow & Pick<MedicalRecord, "contentHash">,
): Promise<boolean> {
  try {
    const contentHashOk = verifyContentHash(
      {
        recordId: row.id,
        patientId: row.patientId,
        organizationId: row.organizationId,
        doctorId: row.doctorId,
        version: row.version,
        timestamp: row.timestamp,
        encryptedPayload: Buffer.from(row.encryptedPayload),
      },
      row.contentHash,
    );
    if (!contentHashOk) return false;

    const recomputed = computeRecordHashHex({
      recordId: row.id,
      patientId: row.patientId,
      organizationId: row.organizationId,
      doctorId: row.doctorId,
      createdBy: row.createdBy,
      recordType: row.recordType,
      version: row.version,
      previousVersionId: row.previousVersionId,
      encryptedPayload: row.encryptedPayload,
      wrappedDek: row.wrappedDek,
      iv: row.iv,
      authTag: row.authTag,
      previousHash: row.previousHash,
      timestamp: row.timestamp,
      signingKeyRef: row.signingKeyRef,
      keyVersion: row.keyVersion,
    });
    if (recomputed !== row.recordHash) return false;

    // Verifies against its own recomputation of the record hash, never the
    // stored column, and returns false (never throws) on any failure.
    return await verifyRecordSignature(row);
  } catch {
    return false;
  }
}

/**
 * The full version chain for a record, oldest first.
 *
 * Metadata only — no decryption, so this needs no purpose and discloses no
 * clinical content.
 */
export async function listVersions(
  recordId: string,
): Promise<RecordMetadata[]> {
  const start = await prisma.medicalRecord.findUnique({
    where: { id: recordId },
    select: METADATA_SELECT,
  });
  if (!start) {
    throw new RecordError("Record not found", "RECORD_NOT_FOUND");
  }

  // Walk back to v1.
  const chain: MetadataRow[] = [start];
  let cursor = start.previousVersionId;
  while (cursor) {
    const previous = await prisma.medicalRecord.findUnique({
      where: { id: cursor },
      select: METADATA_SELECT,
    });
    if (!previous) break;
    chain.unshift(previous);
    cursor = previous.previousVersionId;
  }

  // Then forward to the newest.
  let head: string | undefined = start.id;
  while (head) {
    const next: MetadataRow | null = await prisma.medicalRecord.findFirst({
      where: { previousVersionId: head },
      select: METADATA_SELECT,
    });
    if (!next) break;
    chain.push(next);
    head = next.id;
  }

  return chain.map(toMetadata);
}

/** Recomputes a stored row's content hash. Used by tests and integrity sweeps. */
export async function verifyStoredContentHash(
  recordId: string,
): Promise<boolean> {
  const row = await prisma.medicalRecord.findUnique({
    where: { id: recordId },
    select: {
      id: true,
      patientId: true,
      organizationId: true,
      doctorId: true,
      version: true,
      timestamp: true,
      encryptedPayload: true,
      contentHash: true,
    },
  });
  if (!row) throw new RecordError("Record not found", "RECORD_NOT_FOUND");

  return verifyContentHash(
    {
      recordId: row.id,
      patientId: row.patientId,
      organizationId: row.organizationId,
      doctorId: row.doctorId,
      version: row.version,
      timestamp: row.timestamp,
      encryptedPayload: Buffer.from(row.encryptedPayload),
    },
    row.contentHash,
  );
}
