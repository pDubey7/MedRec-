import type { RecordType, Role } from "@/generated/prisma/enums";

/**
 * Shared vocabulary for the authorisation layer.
 *
 * Actions and resource types are closed unions rather than strings, so a typo
 * in a permission check is a compile error instead of a silent denial (or,
 * worse, a silent allow).
 */

export type Action =
  | "create"
  | "read"
  | "update"
  | "delete"
  | "list"
  | "export"
  | "share"
  /**
   * End a grant early (consent, break-glass). Implemented as the INSERT of a
   * revocation row; nothing is ever updated or deleted.
   */
  | "revoke";

export type ResourceType =
  | "MedicalRecord"
  | "PatientProfile"
  | "LabResult"
  | "Organization"
  | "User"
  | "AuditLog"
  | "ResearchDataset"
  /** An organisation's tamper-evident record chain (hashes and signatures only). */
  | "RecordChain"
  /** A patient's consent grant to a clinician or organisation. */
  | "Consent"
  /** An emergency, time-boxed access grant for one doctor to one patient. */
  | "BreakGlassGrant"
  /**
   * An organisation's unified integrity report (record chain, audit chain,
   * Merkle batches): hashes, signatures and counts only. `create` = seal a
   * Merkle batch.
   */
  | "IntegrityReport";

/**
 * Why the caller wants the data. Purpose-of-use is a first-class input, not
 * metadata: the same doctor reading the same chart is permitted under
 * TREATMENT and refused under RESEARCH.
 */
export type Purpose =
  | "TREATMENT"
  | "PAYMENT"
  | "OPERATIONS"
  | "RESEARCH"
  | "PATIENT_ACCESS"
  | "EMERGENCY";

/** The subject of an authorisation decision. */
export interface AuthzUser {
  id: string;
  role: Role;
  organizationId: string | null;
}

/** The object of an authorisation decision. */
export interface Resource {
  type: ResourceType;
  id?: string;
  /** Patient the resource belongs to, when it is patient data. */
  patientId?: string;
  /** Organisation that holds the resource. */
  organizationId?: string | null;
  /** Whether the record has been de-identified for secondary use. */
  deIdentified?: boolean;
  /**
   * Kind of clinical document, when the resource is ONE record. Consent is
   * scoped by record type; a resource without one (a list, a profile) is
   * covered by consent only if the consent covers every record type.
   */
  recordType?: RecordType;
  /** The user a grant belongs to (BreakGlassGrant: its doctor). */
  ownerUserId?: string;
}

/** How the subject is connected to the patient, as established from the database. */
export interface Relationship {
  type:
    | "SELF"
    | "TREATING_PHYSICIAN"
    | "CONSULTING_PHYSICIAN"
    | "ASSIGNED_NURSE"
    | "ORDERING_PROVIDER"
    | "NONE";
  /** False once the relationship has lapsed (`endedAt` in the past). */
  active: boolean;
  /**
   * Consent and break-glass facts for this subject and patient, loaded by
   * `resolveRelationship` from the database. PRESENT ONLY WHEN THERE ARE ANY:
   * with no grants the relationship is exactly what it was before consent
   * existed. The policies decide activeness from these against `asOf`, so
   * they stay pure.
   */
  grants?: AccessGrantFacts;
}

/** A grant as the policies see it. Activeness is NOT precomputed. */
export interface ConsentFact {
  id: string;
  purposes: ReadonlyArray<Purpose>;
  recordTypes: ReadonlyArray<RecordType>;
  validFrom: Date;
  validUntil: Date;
  revoked: boolean;
}

export interface BreakGlassFact {
  id: string;
  grantedAt: Date;
  expiresAt: Date;
  revoked: boolean;
}

export interface AccessGrantFacts {
  /** The decision-time clock reading the facts are judged against. */
  asOf: Date;
  consents: ReadonlyArray<ConsentFact>;
  breakGlass: ReadonlyArray<BreakGlassFact>;
}

export const NO_RELATIONSHIP: Relationship = { type: "NONE", active: false };

export type Decision = "ALLOW" | "DENY";

export interface AuthzContext {
  user: AuthzUser;
  action: Action;
  resource: Resource;
  purpose: Purpose;
  relationship: Relationship;
}

export interface AuthzResult {
  decision: Decision;
  /** Identifier of the policy that produced the decision, for the audit trail. */
  policy: string;
  /** Human-readable justification, safe to log. */
  reason: string;
}

export function allow(policy: string, reason: string): AuthzResult {
  return { decision: "ALLOW", policy, reason };
}

export function deny(policy: string, reason: string): AuthzResult {
  return { decision: "DENY", policy, reason };
}
