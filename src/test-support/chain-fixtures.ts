import { OrganizationType, RelationshipType, Role } from "@/generated/prisma/enums";
import { getKms } from "@/lib/crypto";
import { prisma } from "@/lib/db";
import type { RecordActor } from "@/lib/records";

/**
 * Database fixtures for tests that write records.
 *
 * Tests run with a fresh random KMS master key and a throwaway keystore (see
 * vitest.setup.ts), so the seeded hospital's signing-key reference does not
 * resolve inside a test process. Records can no longer be written unsigned,
 * so each test file gets its own organisation whose key is minted by the
 * test KMS, plus a doctor in that org with an active TREATING_PHYSICIAN
 * relationship to the seeded patient.
 *
 * The seed and its key logic are untouched.
 */

export interface ChainFixture {
  organizationId: string;
  doctor: RecordActor;
  patientId: string;
  /** TRUNCATEs the record and audit tables, then removes this fixture's org and users. */
  teardown(): Promise<void>;
}

/**
 * Record tables are reset together. Truncating medical_records alone would
 * leave chain_heads pointing at records that no longer exist, so the next
 * append would link to a phantom predecessor. The Merkle tables go with them
 * for the same reason: a batch whose records are gone would make the next
 * seal start past a range that no longer exists.
 *
 * TRUNCATE, not DELETE: DELETE is refused by the append-only triggers.
 * TRUNCATE is a table-owner privilege and fires no row triggers.
 */
export async function truncateRecordTables(): Promise<void> {
  await prisma.$executeRawUnsafe(
    'TRUNCATE TABLE "medical_records", "chain_heads", "signed_anchors", "merkle_batches", "merkle_heads";',
  );
}

/**
 * Audit tables are reset together, for the same reason: a head without its
 * events would make the next append link to a phantom predecessor. Kept
 * separate from truncateRecordTables so demo:tamper and the prompt-4 tests'
 * per-test record resets do not silently wipe audit rows they did not check.
 */
export async function truncateAuditTables(): Promise<void> {
  await prisma.$executeRawUnsafe(
    'TRUNCATE TABLE "audit_events", "audit_heads", "audit_anchors", "audit_unattributed_events";',
  );
}

export async function createChainFixture(label: string): Promise<ChainFixture> {
  const suffix = crypto.randomUUID().slice(0, 8);

  const patient = await prisma.patientProfile.findFirstOrThrow({
    select: { id: true },
    orderBy: { createdAt: "asc" },
  });

  const organization = await prisma.organization.create({
    data: {
      id: crypto.randomUUID(),
      name: `Test org (${label}) ${suffix}`,
      type: OrganizationType.HOSPITAL,
      publicKeyRef: await getKms().generateSigningKey(),
    },
  });

  const doctorUser = await prisma.user.create({
    data: {
      email: `test-doctor-${label}-${suffix}@medrec.test`,
      // Never logs in; not a valid Argon2 hash on purpose.
      passwordHash: "!test-fixture-no-login",
      role: Role.DOCTOR,
      organizationId: organization.id,
    },
  });

  await prisma.careRelationship.create({
    data: {
      clinicianId: doctorUser.id,
      patientId: patient.id,
      type: RelationshipType.TREATING_PHYSICIAN,
    },
  });

  return {
    organizationId: organization.id,
    doctor: {
      id: doctorUser.id,
      role: doctorUser.role,
      organizationId: organization.id,
    },
    patientId: patient.id,
    async teardown() {
      await truncateRecordTables();
      // Every record write is now audited into this org's chain, and
      // audit_events references organizations (ON DELETE RESTRICT).
      await truncateAuditTables();
      // Care relationships cascade from the user.
      await prisma.user.deleteMany({ where: { id: doctorUser.id } });
      await prisma.organization.deleteMany({ where: { id: organization.id } });
    },
  };
}
