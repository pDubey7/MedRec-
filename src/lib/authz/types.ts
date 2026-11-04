import type { Role } from "@/generated/prisma/enums";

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
  | "share";

export type ResourceType =
  | "MedicalRecord"
  | "PatientProfile"
  | "LabResult"
  | "Organization"
  | "User"
  | "AuditLog"
  | "ResearchDataset"
  /** An organisation's tamper-evident record chain (hashes and signatures only). */
  | "RecordChain";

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
