import "dotenv/config";

import {
  CHAIN_RECORD_SELECT,
  computeRecordHashHex,
  signChainHead,
  verifyChain,
  verifyRecordSignature,
  type ChainVerificationReport,
} from "../src/lib/chain";
import { prisma } from "../src/lib/db";
import {
  computeContentHash,
  createRecord,
  verifyStoredContentHash,
  type RecordActor,
} from "../src/lib/records";
import { asTableOwner, triggerStates } from "../src/test-support/attacker";
import { truncateAuditTables, truncateRecordTables } from "../src/test-support/chain-fixtures";

/**
 * npm run demo:tamper
 *
 * Against the dev Postgres and the dev KMS (the seeded hospital's real key):
 *
 *   1. writes a 3-record chain and signs an anchor over it,
 *   2. ATTACK 1: an owner-level attacker disables the append-only trigger and
 *      backdates record 2, recomputing its unsigned contentHash so that the
 *      prompt-3 integrity check still passes,
 *   3. ATTACK 2: the attacker also recomputes every later hash and the chain
 *      head, so the unsigned chain is consistent again,
 *   4. after each attack, runs verifyChain and prints what it found,
 *   5. restores the triggers (they are only ever off inside the attack's own
 *      transaction) and TRUNCATEs the demo rows.
 *
 * Refuses to run if the record tables already hold data, because step 5
 * truncates them. Since the audit log was added, every record write and
 * anchor here is also audited into the hospital's audit chain, so the audit
 * tables are checked and truncated too (otherwise the demo would leave audit
 * events pointing at records it deleted).
 */

const HOSPITAL_ID = "11111111-1111-4111-8111-111111111111";

/** Set once the empty-tables precondition passes; only then may we truncate. */
let ownsRecordTables = false;

const short = (hash: string | undefined) => (hash ? `${hash.slice(0, 12)}…` : "-");

function printReport(title: string, report: ChainVerificationReport) {
  console.log(`\n── verifyChain: ${title}`);
  console.log(`   verdict          ${report.valid ? "VALID" : "INVALID"}`);
  console.log(`   records          ${report.length}`);
  for (const check of report.records) {
    console.log(
      `     #${check.chainSeq}  ${check.recordId}  ${check.failures.length ? check.failures.join(", ") : "ok"}`,
    );
  }

  const broken = report.firstBrokenLink;
  if (broken) {
    console.log(`   FIRST BROKEN     record #${broken.chainSeq} (${broken.recordId})`);
    console.log(`                    failures: ${broken.failures.join(", ")}`);
    console.log(`                    stored recordHash     ${short(broken.storedRecordHash)}`);
    console.log(`                    recomputed recordHash ${short(broken.recomputedRecordHash)}`);
  } else {
    console.log("   first broken     none");
  }

  console.log(`   stored head      ${report.storedHeadMatches ? "matches" : "DOES NOT MATCH"} recomputed chain`);
  console.log(
    `   anchor           ${report.anchor.status}` +
      (report.anchor.count !== undefined
        ? ` (count=${report.anchor.count}, signature ${report.anchor.signatureValid ? "valid" : "INVALID"}, ` +
          `anchored ${short(report.anchor.anchoredHeadHash)} vs recomputed ${short(report.anchor.recomputedHeadHashAtCount)})`
        : ""),
  );
}

async function printSignatures(ids: string[]) {
  console.log("   per-record signatures (verifyRecordSignature):");
  for (const [index, id] of ids.entries()) {
    const row = await prisma.medicalRecord.findUniqueOrThrow({ where: { id }, select: CHAIN_RECORD_SELECT });
    console.log(`     #${index + 1}  ${(await verifyRecordSignature(row)) ? "valid" : "INVALID"}`);
  }
}

async function main() {
  const counts = await prisma.$queryRaw<{ n: number }[]>`
    SELECT ((SELECT count(*) FROM medical_records) + (SELECT count(*) FROM chain_heads)
          + (SELECT count(*) FROM signed_anchors) + (SELECT count(*) FROM audit_events)
          + (SELECT count(*) FROM audit_heads) + (SELECT count(*) FROM audit_anchors)
          + (SELECT count(*) FROM audit_unattributed_events))::int AS n
  `;
  if (counts[0]!.n > 0) {
    throw new Error(
      "demo:tamper truncates medical_records, chain_heads, signed_anchors and the audit tables when it finishes, " +
        "and they are not empty. Refusing to run.",
    );
  }
  ownsRecordTables = true;

  const doctorUser = await prisma.user.findUniqueOrThrow({
    where: { email: "doctor@medrec.local" },
    select: { id: true, role: true, organizationId: true },
  });
  const doctor: RecordActor = doctorUser;
  if (doctor.organizationId !== HOSPITAL_ID) throw new Error("Run `npm run db:seed` first.");
  const patient = await prisma.patientProfile.findFirstOrThrow({ orderBy: { createdAt: "asc" } });

  console.log("── 1. Writing a 3-record chain for the seeded hospital, then signing an anchor");
  const records = [];
  for (const notes of ["Initial consult.", "Prescribed metformin 10mg BD.", "Review: tolerating well."]) {
    records.push(await createRecord({ actor: doctor, patientId: patient.id, recordType: "CONSULTATION_NOTE", payload: { notes } }));
  }
  for (const r of records) {
    console.log(`   #${r.chainSeq}  ${r.id}  prev=${short(r.previousHash)}  hash=${short(r.recordHash)}`);
  }
  const anchor = await signChainHead(HOSPITAL_ID);
  console.log(`   anchor  count=${anchor.count}  head=${short(anchor.headHash)}  signed by ${anchor.signingKeyRef}`);

  printReport("before tampering", await verifyChain(HOSPITAL_ID));

  const r2 = records[1]!;
  const r3 = records[2]!;

  // ── ATTACK 1 ────────────────────────────────────────────────────────────
  console.log("\n── 2. ATTACK 1: owner disables the append-only trigger and backdates record #2 by one day.");
  console.log("      It also recomputes record #2's unsigned contentHash so the old integrity check passes.");
  await asTableOwner(async (tx) => {
    await tx.$executeRawUnsafe(
      `UPDATE medical_records SET "timestamp" = "timestamp" - interval '1 day' WHERE id = $1::uuid`,
      r2.id,
    );
    const row = await tx.medicalRecord.findUniqueOrThrow({ where: { id: r2.id } });
    const forgedContentHash = computeContentHash({
      recordId: row.id,
      patientId: row.patientId,
      organizationId: row.organizationId,
      doctorId: row.doctorId,
      version: row.version,
      timestamp: row.timestamp,
      encryptedPayload: Buffer.from(row.encryptedPayload),
    });
    await tx.$executeRawUnsafe(`UPDATE medical_records SET "contentHash" = $1 WHERE id = $2::uuid`, forgedContentHash, r2.id);
  });
  console.log(`   triggers after attack: ${JSON.stringify(await triggerStates())}`);
  console.log(`   prompt-3 contentHash check on #2: ${(await verifyStoredContentHash(r2.id)) ? "PASSES (forged)" : "fails"}`);

  printReport("after ATTACK 1 (single-record edit)", await verifyChain(HOSPITAL_ID));
  await printSignatures(records.map((r) => r.id));

  // ── ATTACK 2 ────────────────────────────────────────────────────────────
  console.log("\n── 3. ATTACK 2: attacker recomputes the whole chain from #2 onward and rewrites the head.");
  await asTableOwner(async (tx) => {
    const row2 = await tx.medicalRecord.findUniqueOrThrow({ where: { id: r2.id }, select: CHAIN_RECORD_SELECT });
    const h2 = computeRecordHashHex({ ...row2, recordId: row2.id });
    await tx.$executeRawUnsafe(`UPDATE medical_records SET "recordHash" = $1 WHERE id = $2::uuid`, h2, r2.id);
    await tx.$executeRawUnsafe(`UPDATE medical_records SET "previousHash" = $1 WHERE id = $2::uuid`, h2, r3.id);
    const row3 = await tx.medicalRecord.findUniqueOrThrow({ where: { id: r3.id }, select: CHAIN_RECORD_SELECT });
    const h3 = computeRecordHashHex({ ...row3, recordId: row3.id });
    await tx.$executeRawUnsafe(`UPDATE medical_records SET "recordHash" = $1 WHERE id = $2::uuid`, h3, r3.id);
    await tx.$executeRawUnsafe(`UPDATE chain_heads SET "headHash" = $1 WHERE "organizationId" = $2::uuid`, h3, HOSPITAL_ID);
  });

  printReport("after ATTACK 2 (whole chain recomputed)", await verifyChain(HOSPITAL_ID));
  await printSignatures(records.map((r) => r.id));
  console.log(
    "\n   The links are consistent again, but the attacker cannot re-sign: the org's private key never leaves the KMS.",
  );
}

main()
  .catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  })
  .finally(async () => {
    const states = await triggerStates();
    const allOn = Object.values(states).every((state) => state === "O");
    console.log(`\n── 4. Cleanup. Triggers: ${JSON.stringify(states)}${allOn ? " (all enabled)" : "  ← NOT ALL ENABLED"}`);
    if (!allOn) process.exitCode = 1;

    if (ownsRecordTables) {
      await truncateRecordTables();
      await truncateAuditTables();
      console.log("   Demo rows truncated (medical_records, chain_heads, signed_anchors, audit tables).");
    }
    await prisma.$disconnect();
  });
