import { prisma } from "@/lib/db";

import { NO_RELATIONSHIP, type AuthzUser, type Relationship } from "./types";

/**
 * Establishes, from the database, how a subject is connected to a patient.
 *
 * The ABAC policies are pure functions, so this is the one place where
 * relationship facts enter the system. Crucially the answer is never taken
 * from the request body — a caller cannot assert its own relationship.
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

  const relationship = await prisma.careRelationship.findFirst({
    where: {
      patientId,
      clinicianId: user.id,
    },
    select: { type: true, endedAt: true },
    // Prefer a live relationship over a lapsed one when several exist.
    orderBy: [{ endedAt: { sort: "asc", nulls: "first" } }, { establishedAt: "desc" }],
  });

  if (!relationship) {
    return NO_RELATIONSHIP;
  }

  return {
    type: relationship.type,
    active: relationship.endedAt === null || relationship.endedAt > new Date(),
  };
}
