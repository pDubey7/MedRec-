import { Role } from "@/generated/prisma/enums";

import type { Action, AuthzUser, Resource, ResourceType } from "./types";

/**
 * Role-based access control: the coarse first gate.
 *
 * RBAC answers "could someone in this role ever do this?" — it is a
 * capability ceiling, not a decision about a specific record. Narrowing to a
 * *particular* patient's data is the ABAC evaluator's job, and `can()`
 * returning true is never on its own sufficient to release data.
 */

type PermissionMatrix = Readonly<
  Record<Role, Readonly<Partial<Record<ResourceType, ReadonlyArray<Action>>>>>
>;

const ALL_ACTIONS: ReadonlyArray<Action> = [
  "create",
  "read",
  "update",
  "delete",
  "list",
  "export",
  "share",
];

/**
 * Deny-by-default: a role/resource pair that is absent from this table grants
 * nothing. Adding a capability has to be an explicit edit here.
 */
const PERMISSIONS: PermissionMatrix = {
  [Role.PATIENT]: {
    // Patients read their own chart and control who else may see it.
    MedicalRecord: ["read", "list", "export", "share"],
    PatientProfile: ["read", "update"],
    LabResult: ["read", "list", "export"],
    AuditLog: ["read", "list"],
    // Their own consents: grant, list, revoke (consent-management policy).
    Consent: ["create", "list", "revoke"],
  },

  [Role.DOCTOR]: {
    MedicalRecord: ["create", "read", "update", "list", "export"],
    PatientProfile: ["read", "list"],
    LabResult: ["create", "read", "list"],
    // Open and end their OWN emergency grant (break-glass policy).
    BreakGlassGrant: ["create", "revoke"],
  },

  [Role.NURSE]: {
    // No export: bulk extraction is outside a nurse's remit.
    MedicalRecord: ["read", "list", "update"],
    PatientProfile: ["read", "list"],
    LabResult: ["read", "list"],
  },

  [Role.LAB_TECH]: {
    // Lab staff file results; they do not browse clinical narrative.
    LabResult: ["create", "read", "update", "list"],
    PatientProfile: ["read"],
  },

  [Role.HOSPITAL_ADMIN]: {
    // Administers the organisation and reads the audit trail, but has no
    // standing route to clinical content — that is the point of the split.
    Organization: ["read", "update"],
    User: ALL_ACTIONS,
    AuditLog: ["read", "list", "export"],
    // Integrity verification of the org's record chain: hashes, links and
    // signatures only, never clinical content.
    RecordChain: ["read"],
    // After-the-fact review of the org's break-glass grants (PHI-free).
    BreakGlassGrant: ["list"],
    // Unified integrity verification (read) and sealing a Merkle batch
    // (create). Hashes and signatures only; never clinical content.
    IntegrityReport: ["read", "create"],
  },

  [Role.RESEARCHER]: {
    // Only ever de-identified datasets; enforced again in ABAC.
    ResearchDataset: ["read", "list", "export"],
  },
} as const;

/**
 * True when `user`'s role permits `action` on this *type* of resource.
 *
 * Intentionally ignores `resource.id` and the identity of the patient — see
 * the module comment.
 */
export function can(
  user: AuthzUser,
  action: Action,
  resource: Resource | ResourceType,
): boolean {
  const resourceType = typeof resource === "string" ? resource : resource.type;
  const grants = PERMISSIONS[user.role][resourceType];
  return grants !== undefined && grants.includes(action);
}

/** The full grant list for a role, for building UI affordances and for tests. */
export function permissionsFor(
  role: Role,
): Readonly<Partial<Record<ResourceType, ReadonlyArray<Action>>>> {
  return PERMISSIONS[role];
}
