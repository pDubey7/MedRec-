import type { RecordType } from "@/generated/prisma/enums";
import type { AuthzResult, Purpose } from "@/lib/authz";

import type { ClinicalPayload } from "./schemas";

/**
 * A stored record as callers see it: routing metadata plus integrity fields.
 *
 * Note what is absent — there is no `payload` here, and no data key. Ciphertext
 * and the wrapped DEK never leave the service; decryption is a separate,
 * authorised operation (`getRecord`).
 */
export interface RecordMetadata {
  id: string;
  patientId: string;
  organizationId: string;
  doctorId: string;
  version: number;
  recordType: RecordType;
  contentHash: string;
  /** 1-based position in the organisation's hash chain. */
  chainSeq: number;
  /** recordHash of the previous record in the org chain, or GENESIS_HASH. */
  previousHash: string;
  /** sha256 over the canonical record preimage; what the signature covers. */
  recordHash: string;
  /** Ed25519 signature by the organisation key, hex. */
  signature: string;
  signingKeyRef: string;
  keyVersion: number;
  previousVersionId: string | null;
  timestamp: Date;
  createdBy: string;
}

/** The principal on whose behalf a record operation runs. */
export interface RecordActor {
  id: string;
  role: import("@/generated/prisma/enums").Role;
  organizationId: string | null;
}

/**
 * An authorisation decision, returned to `getRecord`'s caller.
 *
 * Persisted: `getRecord` writes the corresponding RECORD_READ audit event
 * (lib/audit) itself, before returning or decrypting. The persisted event is
 * the PHI-free projection of this one: it does NOT store `patientId`, and
 * never anything from the payload.
 */
export interface AccessDecisionEvent {
  actorId: string;
  actorRole: string;
  action: "read" | "create" | "update";
  resourceType: "MedicalRecord";
  resourceId: string;
  patientId: string;
  purpose: Purpose;
  decision: "ALLOW" | "DENY";
  policy: string;
  reason: string;
  occurredAt: Date;
}

export type GetRecordResult =
  | {
      allowed: true;
      record: RecordMetadata;
      payload: ClinicalPayload;
      authz: AuthzResult;
      event: AccessDecisionEvent;
    }
  | {
      allowed: false;
      /** No record and no payload on denial — the caller learns nothing. */
      authz: AuthzResult;
      event: AccessDecisionEvent;
    };
