import { now } from "@/lib/clock";
import { prisma } from "@/lib/db";

import {
  NO_RELATIONSHIP,
  type AccessGrantFacts,
  type AuthzUser,
  type Relationship,
} from "./types";

/**
 * Establishes, from the database, how a subject is connected to a patient.
 *
 * The ABAC policies are pure functions, so this is the one place where
 * relationship facts enter the system. Crucially the answer is never taken
 * from the request body — a caller cannot assert its own relationship.
 *
 * Consent and break-glass are further ways a clinician can be connected to a
 * patient, so their facts are loaded here too (see `loadGrantFacts`). This is
 * how they reach the policies without any change to `guard()` or to
 * `getRecord`, which both already call this function. When the subject holds
 * no grant for the patient, the result is byte-for-byte what it was before
 * consent existed.
 */
export async function resolveRelationship(
  user: AuthzUser,
  patientId: string | undefined,
): Promise<Relationship> {
  if (!patientId) {
    return NO_RELATIONSHIP;
  }

  // Is the subject the patient themselves?
  const profile = await prisma.patientProfile.findUnique({
    where: { id: patientId },
    select: { userId: true },
  });

  if (!profile) {
    return NO_RELATIONSHIP;
  }

  if (profile.userId === user.id) {
    return { type: "SELF", active: true };
  }

  const [relationship, grants] = await Promise.all([
    prisma.careRelationship.findFirst({
      where: {
        patientId,
        clinicianId: user.id,
      },
      select: { type: true, endedAt: true },
      // Prefer a live relationship over a lapsed one when several exist.
      orderBy: [{ endedAt: { sort: "asc", nulls: "first" } }, { establishedAt: "desc" }],
    }),
    loadGrantFacts(user, patientId),
  ]);

  const base: Relationship = relationship
    ? {
        type: relationship.type,
        active: relationship.endedAt === null || relationship.endedAt > new Date(),
      }
    : NO_RELATIONSHIP;

  return grants ? { ...base, grants } : base;
}

/** Roles a consent or break-glass grant can ever apply to (see clinical-access). */
const GRANT_ROLES = new Set(["DOCTOR", "NURSE", "LAB_TECH"]);

/**
 * Consents naming this user or their organisation, and this doctor's
 * break-glass grants, for this one patient. Returns null when there are none.
 *
 * Only grants that have not yet EXPIRED as of the decision-time clock are
 * loaded (that bounds the query). Revoked and not-yet-valid ones are loaded
 * with their flags so the pure policies make the whole decision; expiry is
 * re-checked there against the same `asOf`.
 *
 * READ COMMITTED, one statement per table: a revocation committed before this
 * runs is always seen, which is what makes revocation effective for the very
 * next request.
 */
async function loadGrantFacts(
  user: AuthzUser,
  patientId: string,
): Promise<AccessGrantFacts | null> {
  if (!GRANT_ROLES.has(user.role)) return null;

  const asOf = now();

  const [consents, breakGlass] = await Promise.all([
    prisma.consentGrant.findMany({
      where: {
        patientId,
        validUntil: { gt: asOf },
        OR: [
          { granteeUserId: user.id },
          ...(user.organizationId ? [{ granteeOrganizationId: user.organizationId }] : []),
        ],
      },
      select: {
        id: true,
        purposes: true,
        recordTypes: true,
        validFrom: true,
        validUntil: true,
        revocation: { select: { id: true } },
      },
    }),
    user.role === "DOCTOR"
      ? prisma.breakGlassGrant.findMany({
          where: { patientId, doctorId: user.id, expiresAt: { gt: asOf } },
          select: {
            id: true,
            grantedAt: true,
            expiresAt: true,
            revocation: { select: { id: true } },
          },
        })
      : Promise.resolve([]),
  ]);

  if (consents.length === 0 && breakGlass.length === 0) return null;

  return {
    asOf,
    consents: consents.map((grant) => ({
      id: grant.id,
      purposes: grant.purposes,
      recordTypes: grant.recordTypes,
      validFrom: grant.validFrom,
      validUntil: grant.validUntil,
      revoked: grant.revocation !== null,
    })),
    breakGlass: breakGlass.map((grant) => ({
      id: grant.id,
      grantedAt: grant.grantedAt,
      expiresAt: grant.expiresAt,
      revoked: grant.revocation !== null,
    })),
  };
}
