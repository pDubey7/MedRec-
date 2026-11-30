import "dotenv/config";

import type { Purpose } from "../src/lib/authz";
import { evaluate, resolveRelationship, type AuthzResult, type Resource } from "../src/lib/authz";
import { verifyAuditChain } from "../src/lib/audit";
import type { Principal } from "../src/lib/auth";
import { requestBreakGlass } from "../src/lib/break-glass";
import { verifyChain } from "../src/lib/chain";
import { resetClock, setClock } from "../src/lib/clock";
import { grantConsent, revokeConsent } from "../src/lib/consent";
import { prisma } from "../src/lib/db";
import { breakGlassGrantAudit, consentChangeAudit } from "../src/lib/http/grant-audit";
import { createRecord, getRecord } from "../src/lib/records";

/**
 * npm run demo:consent
 *
 * Consent and break-glass, end to end, through the real service layer and
 * the real policy engine (the same resolveRelationship + evaluate guard()
 * runs), against the seeded hospital:
 *
 *   1. the seeded doctor writes a DIAGNOSIS for the seeded patient,
 *   2. a consulting doctor with NO care relationship is denied,
 *   3. the patient grants them a 10-minute TREATMENT consent for DIAGNOSIS,
 *   4. the consulting doctor reads it (policy consent); the same read at the
 *      consent's validUntil (simulated clock) is denied,
 *   5. the patient revokes; the very next read is denied,
 *   6. the consulting doctor breaks the glass (EMERGENCY, 30 minutes) and
 *      reads twice; each read is its own audit event (policy break-glass),
 *   7. the org's audit trail is printed and both chains are verified,
 *   8. everything the demo wrote is TRUNCATEd and the demo doctor removed.
 *
 * SHORTCUT, stated: step 6 passes `reauthenticatedAt: now` to the service.
 * Over HTTP that value comes from the session's reauthAt claim, which only
 * POST /api/auth/reauthenticate (password + TOTP) can set; this script has
 * no session. Everything else is the code path the routes use.
 *
 * Dev-only; refuses NODE_ENV=production. Refuses to start unless the record,
 * audit, consent and break-glass tables are empty, because it cleans up by
 * TRUNCATE.
 */

const HOSPITAL_ID = "11111111-1111-4111-8111-111111111111";

const TABLES = [
  "medical_records", "chain_heads", "signed_anchors", "merkle_batches", "merkle_heads",
  "audit_events", "audit_heads", "audit_anchors", "audit_unattributed_events",
  "consent_grants", "consent_revocations", "break_glass_grants", "break_glass_revocations",
];
const TRUNCATE_STATEMENT = `TRUNCATE TABLE ${TABLES.map((t) => `"${t}"`).join(", ")};`;

const JUSTIFICATION =
  "Patient brought in unresponsive; treating team unreachable; need diabetes history before insulin.";

function line(label: string, result: { decision: string; policy: string }) {
  const mark = result.decision === "ALLOW" ? "ALLOW" : "DENY ";
  console.log(`   ${mark}  ${label.padEnd(58)} policy=${result.policy}`);
}

async function decide(
  user: { id: string; role: Principal["role"]; organizationId: string | null },
  action: "create" | "revoke" | "read",
  resource: Resource,
  purpose: Purpose,
): Promise<AuthzResult> {
  const relationship = await resolveRelationship(user, resource.patientId);
  return evaluate({ user, action, resource, purpose, relationship });
}

async function main() {
  if (process.env.NODE_ENV === "production") {
    throw new Error("demo:consent is a dev-only script and refuses to run with NODE_ENV=production.");
  }

  const sum = TABLES.map((t) => `(SELECT count(*) FROM "${t}")`).join(" + ");
  const counts = await prisma.$queryRawUnsafe<{ n: number }[]>(`SELECT (${sum})::int AS n`);
  if (counts[0]!.n > 0) {
    throw new Error(
      `demo:consent requires these tables to be empty, and they are not: ${TABLES.join(", ")}.\n` +
        `Refusing to run. To clear them (as the table owner):\n  ${TRUNCATE_STATEMENT}`,
    );
  }

  const doctorRow = await prisma.user.findUnique({
    where: { email: "doctor@medrec.local" },
    select: { id: true, role: true, organizationId: true },
  });
  const patientRow = await prisma.user.findUnique({
    where: { email: "patient@medrec.local" },
    select: { id: true, email: true, role: true, organizationId: true, patientProfile: { select: { id: true } } },
  });
  if (!doctorRow || doctorRow.organizationId !== HOSPITAL_ID || !patientRow?.patientProfile) {
    throw new Error("Seeded doctor/patient not found. Run `npm run db:seed` first.");
  }
  const patientId = patientRow.patientProfile.id;
  const patient: Principal = { ...patientRow, mfaEnabled: true, mfaSatisfied: true };

  // A clinician with NO care relationship to the patient: the person consent
  // and break-glass exist for. Removed at the end.
  const consultant = await prisma.user.create({
    data: {
      email: `demo-consultant-${crypto.randomUUID().slice(0, 8)}@medrec.local`,
      passwordHash: "!demo-consent-no-login",
      role: "DOCTOR",
      organizationId: HOSPITAL_ID,
    },
    select: { id: true, email: true, role: true, organizationId: true },
  });
  const consultantPrincipal: Principal = { ...consultant, mfaEnabled: true, mfaSatisfied: true };

  try {
    console.log("── 1. The treating doctor writes a DIAGNOSIS");
    const record = await createRecord({
      actor: doctorRow,
      patientId,
      recordType: "DIAGNOSIS",
      payload: { diagnosis: "Type 2 diabetes mellitus" },
    });
    console.log(`   record ${record.id}`);
    const recordResource: Resource = {
      type: "MedicalRecord",
      id: record.id,
      patientId,
      organizationId: HOSPITAL_ID,
      recordType: "DIAGNOSIS",
    };
    const read = async (label: string, purpose: Purpose) => {
      const result = await getRecord({ actor: consultant, recordId: record.id, purpose });
      line(label, result.authz);
      return result;
    };

    console.log("\n── 2. A consulting doctor with no care relationship");
    await read("consultant reads, TREATMENT, no consent", "TREATMENT");

    console.log("\n── 3. The patient grants a 10-minute consent (TREATMENT, DIAGNOSIS only)");
    const grantDecision = await decide(patient, "create", { type: "Consent", patientId }, "PATIENT_ACCESS");
    line("patient grants consent", grantDecision);
    const validUntil = new Date(Date.now() + 10 * 60_000);
    const granted = await grantConsent({
      patientUserId: patient.id,
      patientId,
      input: {
        grantee: { userId: consultant.id },
        purposes: ["TREATMENT"],
        recordTypes: ["DIAGNOSIS"],
        validUntil,
      },
      audit: consentChangeAudit("CONSENT_GRANT", patient, { purpose: "PATIENT_ACCESS", ...grantDecision }),
    });
    if (!granted.ok) throw new Error(`grant refused: ${granted.reason}`);
    console.log(`   consent ${granted.consent.id}, valid until ${validUntil.toISOString()}`);

    console.log("\n── 4. The consultant reads under the consent");
    const allowed = await read("consultant reads, TREATMENT", "TREATMENT");
    if (allowed.allowed) console.log(`          decrypted: ${JSON.stringify(allowed.payload)}`);
    await read("consultant reads, OPERATIONS (purpose not consented)", "OPERATIONS");
    setClock(validUntil);
    line(
      `same read at validUntil (simulated clock)`,
      await decide(consultant, "read", recordResource, "TREATMENT"),
    );
    resetClock();

    console.log("\n── 5. The patient revokes; the very next read");
    const revokeDecision = await decide(
      patient,
      "revoke",
      { type: "Consent", id: granted.consent.id, patientId },
      "PATIENT_ACCESS",
    );
    const revoked = await revokeConsent({
      patientUserId: patient.id,
      patientId,
      consentId: granted.consent.id,
      audit: consentChangeAudit("CONSENT_REVOKE", patient, { purpose: "PATIENT_ACCESS", ...revokeDecision }),
    });
    if (!revoked.ok) throw new Error(`revoke refused: ${revoked.reason}`);
    console.log(`   consent ${granted.consent.id} -> ${revoked.consent.status}`);
    await read("consultant reads, TREATMENT, after revoke", "TREATMENT");

    console.log("\n── 6. Break-glass: EMERGENCY, 30 minutes, this patient only");
    await read("consultant reads, EMERGENCY, before breaking the glass", "EMERGENCY");
    const bgDecision = await decide(
      consultant,
      "create",
      { type: "BreakGlassGrant", patientId, organizationId: HOSPITAL_ID },
      "EMERGENCY",
    );
    line("consultant breaks the glass", bgDecision);
    const opened = await requestBreakGlass({
      doctor: consultant,
      patientId,
      reasonCategory: "TREATING_TEAM_UNREACHABLE",
      justification: JUSTIFICATION,
      reauthenticatedAt: new Date(), // see SHORTCUT above
      audit: breakGlassGrantAudit(consultantPrincipal, { purpose: "EMERGENCY", ...bgDecision }),
    });
    if (!opened.ok) throw new Error(`break-glass refused: ${opened.reason}`);
    console.log(
      `   grant ${opened.grant.id}, expires ${opened.grant.expiresAt.toISOString()}, ` +
        `justification-sha256 ${opened.grant.justificationHash.slice(0, 16)}...`,
    );
    await read("consultant reads, EMERGENCY (1st)", "EMERGENCY");
    await read("consultant reads, EMERGENCY (2nd)", "EMERGENCY");
    await read("consultant reads, TREATMENT (break-glass is EMERGENCY only)", "TREATMENT");

    console.log("\n── 7. The hospital's audit trail (PHI-free), and verification");
    const events = await prisma.auditEvent.findMany({
      where: { organizationId: HOSPITAL_ID },
      orderBy: { seq: "asc" },
      select: { seq: true, action: true, result: true, actorRole: true, purpose: true, policy: true, reason: true },
    });
    for (const e of events) {
      const loud = e.policy === "break-glass" ? "  <<< BREAK-GLASS" : "";
      console.log(
        `   #${String(e.seq).padStart(2)} ${e.action.padEnd(18)} ${e.result.padEnd(7)} ${e.actorRole.padEnd(8)} ` +
          `${(e.purpose ?? "-").padEnd(14)} ${(e.policy ?? "-").padEnd(22)}${loud}`,
      );
      if (e.policy === "break-glass") console.log(`        reason: ${e.reason}`);
    }
    const dump = JSON.stringify(events);
    console.log(`\n   justification text in the audit trail?  ${dump.includes("unresponsive") ? "YES (BUG)" : "no"}`);
    const recordChain = await verifyChain(HOSPITAL_ID);
    const auditChain = await verifyAuditChain(HOSPITAL_ID);
    console.log(`   record chain valid: ${recordChain.valid} (${recordChain.length} records)`);
    console.log(`   audit chain valid:  ${auditChain.valid} (${auditChain.length} events)`);
  } finally {
    resetClock();
    console.log("\n── 8. Cleanup (TRUNCATE as table owner; DELETE is refused by triggers)");
    await prisma.$executeRawUnsafe(TRUNCATE_STATEMENT);
    await prisma.user.deleteMany({ where: { id: consultant.id } });
    console.log("   tables emptied, demo consultant removed");
  }
}

main()
  .catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
