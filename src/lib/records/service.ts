import type { MedicalRecord } from "@/generated/prisma/client";
import type { RecordType } from "@/generated/prisma/enums";
import { evaluate, resolveRelationship, type Purpose } from "@/lib/authz";
import {
  canonicalize,
  decryptRecord,
  deserialize,
  encryptRecord,
  serialize,
  type EncryptedRecord,
} from "@/lib/crypto";
import { prisma } from "@/lib/db";

import { computeContentHash, verifyContentHash } from "./content-hash";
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
 *     this file. A test asserts that statically, so adding one fails CI.
 *   • The payload is sealed with the row's own id as AES-GCM additional
 *     authenticated data, so ciphertext cannot be transplanted between rows.
 *   • A Postgres trigger rejects UPDATE of any clinical or identity column and
 *     rejects DELETE outright — raw SQL cannot get around it either.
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
  previousHash: true,
  signature: true,
  signingKeyRef: true,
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
    previousHash: row.previousHash,
    // Bytes -> hex so the metadata object stays JSON-safe.
    signature: row.signature ? Buffer.from(row.signature).toString("hex") : null,
    signingKeyRef: row.signingKeyRef,
    previousVersionId: row.previousVersionId,
    timestamp: row.timestamp,
    createdBy: row.createdBy,
  };
}

/**
 * Prisma's `Bytes` input is a plain `Uint8Array`; Node's `Buffer` is not
 * assignable to it (its backing store is typed `ArrayBufferLike`). Convert at
 * the persistence boundary rather than weakening the types above it.
 */
function toBytes(buffer: Buffer): Uint8Array<ArrayBuffer> {
  // Allocated over a plain ArrayBuffer explicitly: `new Uint8Array(buffer)`
  // infers ArrayBufferLike, which Prisma's Bytes input rejects.
  const bytes = new Uint8Array(new ArrayBuffer(buffer.byteLength));
  bytes.set(buffer);
  return bytes;
}

export class RecordError extends Error {
  constructor(
    message: string,
    readonly code:
      | "PATIENT_NOT_FOUND"
      | "RECORD_NOT_FOUND"
      | "NOT_LATEST_VERSION"
      | "NO_ORGANIZATION"
      | "INTEGRITY_FAILURE",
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
}

/**
 * Writes version 1 of a new record.
 *
 * The row id is generated here rather than by the database, because it is
 * needed as AAD before the ciphertext exists.
 */
export async function createRecord(
  params: CreateRecordParams,
): Promise<RecordMetadata> {
  const { actor, patientId, recordType, payload } = params;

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
  const timestamp = new Date();
  const sealed = await sealPayload(recordId, payload);

  const contentHash = computeContentHash({
    recordId,
    patientId,
    organizationId: actor.organizationId,
    doctorId: actor.id,
    version: 1,
    timestamp,
    encryptedPayload: sealed.encryptedPayload,
  });

  const row = await prisma.medicalRecord.create({
    data: {
      id: recordId,
      patientId,
      organizationId: actor.organizationId,
      doctorId: actor.id,
      version: 1,
      recordType,
      encryptedPayload: toBytes(sealed.encryptedPayload),
      wrappedDek: toBytes(sealed.wrappedDek),
      iv: toBytes(sealed.iv),
      authTag: toBytes(sealed.authTag),
      contentHash,
      // Reserved for the next milestone. Written null, never back-filled here.
      previousHash: null,
      signature: null,
      signingKeyRef: null,
      previousVersionId: null,
      timestamp,
      createdBy: actor.id,
    },
    select: METADATA_SELECT,
  });

  return toMetadata(row);
}

export interface AmendRecordParams {
  actor: RecordActor;
  recordId: string;
  payload: ClinicalPayload;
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
  const { actor, recordId, payload } = params;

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
  const timestamp = new Date();
  const sealed = await sealPayload(newId, payload);

  const contentHash = computeContentHash({
    recordId: newId,
    patientId: previous.patientId,
    organizationId: actor.organizationId,
    doctorId: actor.id,
    version: previous.version + 1,
    timestamp,
    encryptedPayload: sealed.encryptedPayload,
  });

  const row = await prisma.medicalRecord.create({
    data: {
      id: newId,
      patientId: previous.patientId,
      organizationId: actor.organizationId,
      doctorId: actor.id,
      version: previous.version + 1,
      recordType: previous.recordType,
      encryptedPayload: toBytes(sealed.encryptedPayload),
      wrappedDek: toBytes(sealed.wrappedDek),
      iv: toBytes(sealed.iv),
      authTag: toBytes(sealed.authTag),
      contentHash,
      previousHash: null,
      signature: null,
      signingKeyRef: null,
      previousVersionId: previous.id,
      timestamp,
      createdBy: actor.id,
    },
    select: METADATA_SELECT,
  });

  return toMetadata(row);
}

export interface GetRecordParams {
  actor: RecordActor;
  recordId: string;
  purpose: Purpose;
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
 */
export async function getRecord(
  params: GetRecordParams,
): Promise<GetRecordResult> {
  const { actor, recordId, purpose } = params;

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

  if (authz.decision === "DENY" || !row) {
    return { allowed: false, authz, event };
  }

  // Integrity is checked before the plaintext is handed over, so a tampered
  // row is refused rather than silently trusted.
  if (
    !verifyContentHash(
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
    )
  ) {
    throw new RecordError(
      `Content hash mismatch for record ${row.id}`,
      "INTEGRITY_FAILURE",
    );
  }

  return {
    allowed: true,
    record: toMetadata(row),
    payload: await openPayload(row),
    authz,
    event,
  };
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
