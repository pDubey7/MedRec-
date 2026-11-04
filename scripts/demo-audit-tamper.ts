import "dotenv/config";

import {
  actorOf,
  AUDIT_EVENT_SELECT,
  AUDIT_POLICIES,
  AUDIT_REASONS,
  auditHashInput,
  computeAuditEventHashHex,
  recordAuditEvent,
  signAuditHead,
  verifyAuditChain,
  verifyAuditEventSignature,
  type AuditChainVerificationReport,
} from "../src/lib/audit";
import { login } from "../src/lib/auth";
import { prisma } from "../src/lib/db";
import { amendRecord, createRecord, getRecord, type RecordActor } from "../src/lib/records";
import { asAuditTableOwner, triggerStates } from "../src/test-support/attacker";
import { truncateAuditTables, truncateRecordTables } from "../src/test-support/chain-fixtures";

/**
 * npm run demo:audit-tamper
 *
 * Against the dev Postgres and the dev KMS (the seeded hospital's real key):
 *
 *   1. writes real audit events through the real code paths: a doctor login,
 *      a record create, an ALLOWED read, a DENIED read (lab tech, no care
 *      relationship), and an amendment; then signs an audit anchor,
 *   2. ATTACK 1: an owner-level attacker disables the audit_events trigger
 *      inside one transaction and rewrites the DENIED read as ALLOWED -
 *      covering up a refused access,
 *   3. ATTACK 2: the attacker also recomputes every later event hash, every
 *      link and the audit head, so the unsigned chain is consistent again,
 *   4. after each attack runs verifyAuditChain and prints the first broken
 *      event, per-event signatures and the anchor verdict,
 *   5. cleans up: triggers are only ever off inside the attack transaction;
 *      the demo rows are TRUNCATEd.
 *
 * Refuses to start unless the audit tables (and the record tables, which it
 * also writes and truncates) are empty.
 */

const HOSPITAL_ID = "11111111-1111-4111-8111-111111111111";
const PASSWORD = "correct-horse-battery-staple";

let ownsTables = false;

const short = (hash: string | undefined | null) => (hash ? `${hash.slice(0, 12)}…` : "-");

function printReport(title: string, report: AuditChainVerificationReport, labels: Map<string, string>) {
  console.log(`\n── verifyAuditChain: ${title}`);
  console.log(`   verdict          ${report.valid ? "VALID" : "INVALID"}`);
  console.log(`   events           ${report.length}`);
  for (const check of report.events) {
    console.log(
      `     #${check.seq}  ${(labels.get(check.eventId) ?? "").padEnd(34)} ${check.failures.length ? check.failures.join(", ") : "ok"}`,
    );
  }
  const broken = report.firstBrokenEvent;
  if (broken) {
    console.log(`   FIRST BROKEN     event #${broken.seq} (${broken.eventId}) ${broken.action}`);
    console.log(`                    failures: ${broken.failures.join(", ")}`);
    console.log(`                    stored eventHash     ${short(broken.storedEventHash)}`);
    console.log(`                    recomputed eventHash ${short(broken.recomputedEventHash)}`);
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

async function printSignatures() {
  console.log("   per-event signatures (verifyAuditEventSignature):");
  const rows = await prisma.auditEvent.findMany({
    where: { organizationId: HOSPITAL_ID },
    select: AUDIT_EVENT_SELECT,
    orderBy: { seq: "asc" },
  });
  for (const row of rows) {
    console.log(`     #${row.seq}  ${(await verifyAuditEventSignature(row)) ? "valid" : "INVALID"}`);
  }
}

async function main() {
  const [counts] = await prisma.$queryRaw<{ n: number }[]>`
    SELECT ((SELECT count(*) FROM audit_events) + (SELECT count(*) FROM audit_heads)
          + (SELECT count(*) FROM audit_anchors) + (SELECT count(*) FROM audit_unattributed_events)
          + (SELECT count(*) FROM medical_records) + (SELECT count(*) FROM chain_heads)
          + (SELECT count(*) FROM signed_anchors))::int AS n
  `;
  if (counts!.n > 0) {
    throw new Error(
      "demo:audit-tamper TRUNCATEs the audit tables (audit_events, audit_heads, audit_anchors, " +
        "audit_unattributed_events) and the record tables when it finishes, and they are not empty. Refusing to run.",
    );
  }
  ownsTables = true;

  const doctorUser = await prisma.user.findUniqueOrThrow({
    where: { email: "doctor@medrec.local" },
    select: { id: true, role: true, organizationId: true },
  });
  const labTech: RecordActor = await prisma.user.findUniqueOrThrow({
    where: { email: "labtech@medrec.local" },
    select: { id: true, role: true, organizationId: true },
  });
  const doctor: RecordActor = doctorUser;
  if (doctor.organizationId !== HOSPITAL_ID) throw new Error("Run `npm run db:seed` first.");
  const patient = await prisma.patientProfile.findFirstOrThrow({ orderBy: { createdAt: "asc" } });

  console.log("── 1. Writing real audit events for the seeded hospital");

  // Login: the real authentication check, audited exactly as the route does.
  const result = await login({ email: "doctor@medrec.local", password: PASSWORD });
  if (!result.ok) throw new Error("Seeded doctor could not log in");
  await recordAuditEvent({
    ...actorOf(result.principal),
    action: "LOGIN",
    targetType: "User",
    targetId: result.principal.id,
    result: "SUCCESS",
    policy: AUDIT_POLICIES.AUTHENTICATION,
    reason: AUDIT_REASONS.PASSWORD_VERIFIED,
  });

  const record = await createRecord({
    actor: doctor,
    patientId: patient.id,
    recordType: "PRESCRIPTION",
    payload: { prescriptions: [{ medication: "metformin", doseMg: 10, frequency: "BD" }] },
  });
  const allowed = await getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" });
  const denied = await getRecord({ actor: labTech, recordId: record.id, purpose: "TREATMENT" });
  await amendRecord({
    actor: doctor,
    recordId: record.id,
    payload: { prescriptions: [{ medication: "metformin", doseMg: 20, frequency: "BD" }] },
  });
  console.log(`   doctor read: ${allowed.allowed ? "ALLOWED" : "denied"}; lab tech read: ${denied.allowed ? "allowed" : "DENIED"}`);

  const anchor = await signAuditHead(HOSPITAL_ID);
  console.log(`   audit anchor  count=${anchor.count}  head=${short(anchor.headHash)}  signed by ${anchor.signingKeyRef}`);

  const rows = await prisma.auditEvent.findMany({
    where: { organizationId: HOSPITAL_ID },
    orderBy: { seq: "asc" },
  });
  const labels = new Map(rows.map((r) => [r.id, `${r.action} ${r.result} (${r.actorRole})`]));
  for (const r of rows) {
    console.log(`   #${r.seq}  ${labels.get(r.id)!.padEnd(34)} prev=${short(r.previousHash)}  hash=${short(r.eventHash)}`);
  }

  printReport("before tampering", await verifyAuditChain(HOSPITAL_ID), labels);

  const victim = rows.find((r) => r.action === "RECORD_READ" && r.result === "DENY")!;

  // ── ATTACK 1 ────────────────────────────────────────────────────────────
  console.log(`\n── 2. ATTACK 1: owner disables the audit_events trigger and rewrites event #${victim.seq}`);
  console.log("      (the lab tech's DENIED read) as ALLOWED - covering up a refused access.");
  await asAuditTableOwner(async (tx) => {
    await tx.$executeRawUnsafe(`UPDATE audit_events SET result = 'ALLOW' WHERE id = $1::uuid`, victim.id);
  });
  console.log(`   triggers after attack: ${JSON.stringify(await triggerStates())}`);
  labels.set(victim.id, `${victim.action} ALLOW (forged)`);

  printReport("after ATTACK 1 (single-event edit)", await verifyAuditChain(HOSPITAL_ID), labels);
  await printSignatures();

  // ── ATTACK 2 ────────────────────────────────────────────────────────────
  console.log(`\n── 3. ATTACK 2: attacker recomputes every hash and link from #${victim.seq} onward and rewrites the head.`);
  await asAuditTableOwner(async (tx) => {
    const all = await tx.auditEvent.findMany({
      where: { organizationId: HOSPITAL_ID },
      select: AUDIT_EVENT_SELECT,
      orderBy: { seq: "asc" },
    });
    let previous = all[victim.seq - 2]!.eventHash;
    for (const row of all.slice(victim.seq - 1)) {
      const hash = computeAuditEventHashHex(auditHashInput(row, previous));
      await tx.$executeRawUnsafe(
        `UPDATE audit_events SET "previousHash" = $1, "eventHash" = $2 WHERE id = $3::uuid`,
        previous,
        hash,
        row.id,
      );
      previous = hash;
    }
    await tx.$executeRawUnsafe(
      `UPDATE audit_heads SET "headHash" = $1 WHERE "organizationId" = $2::uuid`,
      previous,
      HOSPITAL_ID,
    );
  });

  printReport("after ATTACK 2 (whole audit chain recomputed)", await verifyAuditChain(HOSPITAL_ID), labels);
  await printSignatures();
  console.log(
    "\n   The links are consistent again, but the attacker cannot re-sign: the org's private key never leaves the KMS,",
  );
  console.log("   so the forged event and every re-linked successor fail their signatures, and the anchor no longer matches.");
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
    if (ownsTables) {
      await truncateAuditTables();
      await truncateRecordTables();
      console.log("   Demo rows truncated (audit_events, audit_heads, audit_anchors, audit_unattributed_events, record tables).");
    }
    await prisma.$disconnect();
  });
