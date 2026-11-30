import "dotenv/config";

import { signChainHead } from "../src/lib/chain";
import { prisma } from "../src/lib/db";
import { amendRecord, createRecord, type RecordActor } from "../src/lib/records";

/**
 * npm run demo:prep
 *
 * Seeds the dev database with three recognisable clinical records for the
 * seeded hospital, doctor and patient, and LEAVES them there, so the UI and
 * the audit log have something real to show:
 *
 *   1. a DIAGNOSIS     ("type 2 diabetes"),
 *   2. a PRESCRIPTION  (metformin 10mg),
 *   3. an amendment of that prescription (metformin 20mg) - version 2,
 *
 * then signs one chain anchor over the result.
 *
 * Everything goes through the real service layer (createRecord / amendRecord /
 * signChainHead): the rows are envelope-encrypted, signed with the org's KMS
 * key, hash-chained and audited exactly like rows written over HTTP. No raw
 * SQL writes, no test-support shortcuts.
 *
 * Dev-only: refuses to run when NODE_ENV is "production". Refuses to start
 * unless the record and audit tables are empty, so the chain it writes starts
 * at sequence 1 and is the whole story.
 *
 * demo:tamper and demo:audit-tamper refuse to run on non-empty tables, so the
 * rows written here must be TRUNCATEd (as the table owner) before running them.
 */

const HOSPITAL_ID = "11111111-1111-4111-8111-111111111111";

const TRUNCATE_STATEMENT =
  'TRUNCATE TABLE "medical_records", "chain_heads", "signed_anchors", "merkle_batches", "merkle_heads", ' +
  '"audit_events", "audit_heads", "audit_anchors", "audit_unattributed_events";';

async function main() {
  if (process.env.NODE_ENV === "production") {
    throw new Error("demo:prep is a dev-only script and refuses to run with NODE_ENV=production.");
  }

  const counts = await prisma.$queryRaw<{ n: number }[]>`
    SELECT ((SELECT count(*) FROM medical_records) + (SELECT count(*) FROM chain_heads)
          + (SELECT count(*) FROM signed_anchors) + (SELECT count(*) FROM audit_events)
          + (SELECT count(*) FROM audit_heads) + (SELECT count(*) FROM audit_anchors)
          + (SELECT count(*) FROM audit_unattributed_events)
          + (SELECT count(*) FROM merkle_batches) + (SELECT count(*) FROM merkle_heads))::int AS n
  `;
  if (counts[0]!.n > 0) {
    throw new Error(
      "demo:prep requires medical_records, chain_heads, signed_anchors, the Merkle tables and the audit tables to be empty, " +
        `and they are not. Refusing to run. To clear them (as the table owner):\n  ${TRUNCATE_STATEMENT}`,
    );
  }

  const doctorUser = await prisma.user.findUnique({
    where: { email: "doctor@medrec.local" },
    select: { id: true, role: true, organizationId: true },
  });
  if (!doctorUser || doctorUser.organizationId !== HOSPITAL_ID) {
    throw new Error("Seeded doctor not found in the seeded hospital. Run `npm run db:seed` first.");
  }
  const doctor: RecordActor = doctorUser;

  const patient = await prisma.patientProfile.findFirst({
    where: { user: { email: "patient@medrec.local" } },
    select: { id: true },
  });
  if (!patient) throw new Error("Seeded patient not found. Run `npm run db:seed` first.");

  console.log("── Writing demo records for the seeded hospital (real service layer)");

  const diagnosis = await createRecord({
    actor: doctor,
    patientId: patient.id,
    recordType: "DIAGNOSIS",
    payload: {
      diagnosis: "Type 2 diabetes mellitus",
      notes: "HbA1c 58 mmol/mol. Newly diagnosed type 2 diabetes; lifestyle advice given.",
    },
  });

  const prescription = await createRecord({
    actor: doctor,
    patientId: patient.id,
    recordType: "PRESCRIPTION",
    payload: {
      prescriptions: [{ medication: "metformin", doseMg: 10, frequency: "twice daily with meals" }],
      notes: "Start metformin 10mg twice daily for type 2 diabetes.",
    },
  });

  const amendment = await amendRecord({
    actor: doctor,
    recordId: prescription.id,
    payload: {
      prescriptions: [{ medication: "metformin", doseMg: 20, frequency: "twice daily with meals" }],
      notes: "Dose increased: metformin 20mg twice daily for type 2 diabetes.",
    },
  });

  const anchor = await signChainHead(HOSPITAL_ID);

  console.log(`   DIAGNOSIS     v${diagnosis.version}  ${diagnosis.id}  (type 2 diabetes)`);
  console.log(`   PRESCRIPTION  v${prescription.version}  ${prescription.id}  (metformin 10mg)`);
  console.log(`   PRESCRIPTION  v${amendment.version}  ${amendment.id}  (metformin 20mg, amends ${prescription.id})`);
  console.log(`   anchor        count=${anchor.count}  signed by ${anchor.signingKeyRef}`);
  console.log(`   patient       ${patient.id}`);

  console.log(
    "\n   These rows are LEFT in the database. Before `npm run demo:tamper` (or demo:audit-tamper),\n" +
      "   clear them as the table owner (DELETE is refused by the append-only triggers):\n\n" +
      `     ${TRUNCATE_STATEMENT}\n`,
  );
}

main()
  .catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
