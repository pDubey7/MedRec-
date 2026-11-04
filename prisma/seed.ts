import "dotenv/config";

import { OrganizationType, RelationshipType, Role } from "../src/generated/prisma/enums";
import { hashPassword } from "../src/lib/auth/password";
import { getKms } from "../src/lib/crypto";
import { createPrismaClient } from "../src/lib/db";

/**
 * Development seed: one hospital, one doctor, one patient, one lab tech, one
 * hospital admin (who can verify the hospital's record chain).
 *
 * The doctor and the patient are deliberately linked by a CareRelationship,
 * because that row is what the ABAC treatment policy checks. Without it the
 * doctor would be refused the patient's chart even with a valid session —
 * which is exactly the behaviour the seed lets you verify by hand.
 *
 * Passwords are development-only and must never ship to a real environment.
 */
const prisma = createPrismaClient();

const DEV_PASSWORD = "correct-horse-battery-staple";

const HOSPITAL_ID = "11111111-1111-4111-8111-111111111111";

async function main() {
  const passwordHash = await hashPassword(DEV_PASSWORD);
  const kms = getKms();

  // Mint a real Ed25519 signing key for the hospital. Only the kms:// reference
  // is stored on the row; the private half stays wrapped inside the KMS
  // keystore, and the public half is fetched through the KMS when verifying.
  //
  // An existing reference is reused only if it still resolves to a real key --
  // a dangling ref (a placeholder, or a keystore that has been wiped) is
  // replaced rather than carried forward.
  const existing = await prisma.organization.findUnique({
    where: { id: HOSPITAL_ID },
    select: { publicKeyRef: true },
  });

  const publicKeyRef = (await resolves(existing?.publicKeyRef))
    ? existing!.publicKeyRef!
    : await kms.generateSigningKey();

  async function resolves(keyRef: string | null | undefined): Promise<boolean> {
    if (!keyRef) return false;
    try {
      await kms.getPublicKey(keyRef);
      return true;
    } catch {
      return false;
    }
  }

  const hospital = await prisma.organization.upsert({
    where: { id: HOSPITAL_ID },
    update: { publicKeyRef },
    create: {
      id: HOSPITAL_ID,
      name: "St. Aloysius General Hospital",
      type: OrganizationType.HOSPITAL,
      publicKeyRef,
    },
  });

  const doctor = await prisma.user.upsert({
    where: { email: "doctor@medrec.local" },
    update: {},
    create: {
      email: "doctor@medrec.local",
      passwordHash,
      role: Role.DOCTOR,
      organizationId: hospital.id,
    },
  });

  const labTech = await prisma.user.upsert({
    where: { email: "labtech@medrec.local" },
    update: {},
    create: {
      email: "labtech@medrec.local",
      passwordHash,
      role: Role.LAB_TECH,
      organizationId: hospital.id,
    },
  });

  // Verifies the hospital's tamper-evident chain (RecordChain:read under
  // OPERATIONS). Has no route to clinical content.
  const admin = await prisma.user.upsert({
    where: { email: "admin@medrec.local" },
    update: {},
    create: {
      email: "admin@medrec.local",
      passwordHash,
      role: Role.HOSPITAL_ADMIN,
      organizationId: hospital.id,
    },
  });

  // Patients are not staff, so they belong to no organisation.
  const patientUser = await prisma.user.upsert({
    where: { email: "patient@medrec.local" },
    update: {},
    create: {
      email: "patient@medrec.local",
      passwordHash,
      role: Role.PATIENT,
      organizationId: null,
    },
  });

  const patientProfile = await prisma.patientProfile.upsert({
    where: { userId: patientUser.id },
    update: {},
    create: {
      userId: patientUser.id,
      mrn: "MRN-000001",
      givenName: "Ada",
      familyName: "Lovelace",
      dateOfBirth: new Date("1985-12-10"),
    },
  });

  await prisma.careRelationship.upsert({
    where: {
      clinicianId_patientId_type: {
        clinicianId: doctor.id,
        patientId: patientProfile.id,
        type: RelationshipType.TREATING_PHYSICIAN,
      },
    },
    update: { endedAt: null },
    create: {
      clinicianId: doctor.id,
      patientId: patientProfile.id,
      type: RelationshipType.TREATING_PHYSICIAN,
    },
  });

  console.log("Seed complete.\n");
  console.log(`  Organization    ${hospital.name} (${hospital.id})`);
  console.log(`  Signing key     ${hospital.publicKeyRef}`);
  console.log(
    `  Public key      ${(await kms.getPublicKey(publicKeyRef)).split("\n")[1]}...`,
  );
  console.log(`  Doctor          doctor@medrec.local   ${doctor.id}`);
  console.log(`  Patient         patient@medrec.local  ${patientUser.id}`);
  console.log(`  Lab tech        labtech@medrec.local  ${labTech.id}`);
  console.log(`  Hospital admin  admin@medrec.local    ${admin.id}`);
  console.log(`  Patient profile ${patientProfile.id}`);
  console.log(`\n  Password for all seeded accounts: ${DEV_PASSWORD}`);
  console.log(
    `\n  Try:  curl -H 'X-Purpose-Of-Use: TREATMENT' .../api/patients/${patientProfile.id}`,
  );
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
