import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { OrganizationType } from "@/generated/prisma/enums";
import { lockChainHead } from "@/lib/chain/head";
import { signChainHead, verifyChain } from "@/lib/chain";
import { prisma } from "@/lib/db";
import {
  amendRecord,
  createRecord,
  getRecord,
  type ClinicalPayload,
  type RecordActor,
} from "@/lib/records";
import {
  asAuditTableOwner,
  dumpAuditTables,
  triggerStates,
  withAuditWritesFailing,
} from "@/test-support/attacker";
import {
  createChainFixture,
  truncateAuditTables,
  truncateRecordTables,
  type ChainFixture,
} from "@/test-support/chain-fixtures";

import { lockAuditHead } from "./append";
import {
  ANONYMOUS_ACTOR,
  AUDIT_EVENT_SELECT,
  AuditWriteError,
  actorOf,
  auditHashInput,
  computeAuditEventHashHex,
  listAuditEvents,
  recordAuditEvent,
  signAuditHead,
  verifyAuditChain,
  verifyAuditEventSignature,
} from "./index";

/**
 * The audit log, against the REAL dev Postgres on :5435. No mocks: locks,
 * unique indexes, CHECKs and triggers are the real ones, and the fail-closed
 * tests make Postgres itself refuse audit inserts.
 *
 * The HTTP wiring (login, logout, MFA, every guard() decision) is exercised
 * against a running server by src/app/api/audit.e2e.test.ts.
 */

let fixture: ChainFixture;
let other: ChainFixture;
let doctor: RecordActor;
let labTech: RecordActor;
let patientUser: RecordActor;

/** Clinical strings that must never reach an audit table. */
const PHI = {
  diagnosis: "Zebra-fever-PHI-7731 with hepatic involvement",
  medication: "phi-quinolone-9902",
  notes: "PHI-NOTE patient disclosed history of something sensitive",
  amendedNotes: "PHI-AMENDED dose doubled after review",
};

const PAYLOAD: ClinicalPayload = {
  diagnosis: PHI.diagnosis,
  prescriptions: [{ medication: PHI.medication, doseMg: 10, frequency: "BD" }],
  notes: PHI.notes,
};

async function actorFor(email: string): Promise<RecordActor> {
  return prisma.user.findUniqueOrThrow({
    where: { email },
    select: { id: true, role: true, organizationId: true },
  });
}

beforeAll(async () => {
  await truncateRecordTables();
  await truncateAuditTables();
  fixture = await createChainFixture("audit");
  other = await createChainFixture("audit-other");
  doctor = fixture.doctor;
  labTech = await actorFor("labtech@medrec.local");
  patientUser = await actorFor("patient@medrec.local");
});

beforeEach(async () => {
  await truncateRecordTables();
  await truncateAuditTables();
});

afterAll(async () => {
  await fixture.teardown();
  await other.teardown();
  await prisma.$disconnect();
});

function create(f: ChainFixture = fixture, payload: ClinicalPayload = PAYLOAD) {
  return createRecord({
    actor: f.doctor,
    patientId: f.patientId,
    recordType: "DIAGNOSIS",
    payload,
  });
}

async function events(organizationId = fixture.organizationId) {
  return prisma.auditEvent.findMany({
    where: { organizationId },
    select: AUDIT_EVENT_SELECT,
    orderBy: { seq: "asc" },
  });
}

async function eventCount(organizationId = fixture.organizationId) {
  return prisma.auditEvent.count({ where: { organizationId } });
}

/** Runs `op` and returns the audit events it added to the org chain. */
async function added<T>(op: () => Promise<T>, organizationId = fixture.organizationId) {
  const before = await eventCount(organizationId);
  const value = await op();
  const all = await events(organizationId);
  return { value, events: all.slice(before) };
}

// ---------------------------------------------------------------------------
describe("clean audit chain", () => {
  it("verifies end to end: hashes, links, signatures and the anchor", async () => {
    const record = await create();
    await getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" });
    await getRecord({ actor: labTech, recordId: record.id, purpose: "TREATMENT" });
    await amendRecord({ actor: doctor, recordId: record.id, payload: { notes: PHI.amendedNotes } });
    await signChainHead(fixture.organizationId);

    const anchor = await signAuditHead(fixture.organizationId);
    expect(anchor.count).toBe(5);

    const report = await verifyAuditChain(fixture.organizationId);
    expect(report.valid).toBe(true);
    // 5 events, the anchor over them, then the AUDIT_ANCHOR_SIGN event.
    expect(report.length).toBe(6);
    expect(report.firstBrokenEvent).toBeNull();
    expect(report.events.every((e) => e.failures.length === 0)).toBe(true);
    expect(report.storedHeadMatches).toBe(true);
    expect(report.anchor).toMatchObject({ status: "VALID", count: 5, signatureValid: true });

    const rows = await events();
    expect(rows.map((r) => r.action)).toEqual([
      "RECORD_CREATE",
      "RECORD_READ",
      "RECORD_READ",
      "RECORD_AMEND",
      "RECORD_CHAIN_ANCHOR_SIGN",
      "AUDIT_ANCHOR_SIGN",
    ]);
    expect(rows[0]!.previousHash).toBe("0".repeat(64));
    for (let i = 1; i < rows.length; i++) {
      expect(rows[i]!.previousHash).toBe(rows[i - 1]!.eventHash);
    }
    for (const row of rows) expect(await verifyAuditEventSignature(row)).toBe(true);

    // The record chain is unaffected and still verifies.
    expect((await verifyChain(fixture.organizationId)).valid).toBe(true);
  });

  it("an empty audit chain with no anchor is trivially valid", async () => {
    expect(await verifyAuditChain(fixture.organizationId)).toMatchObject({
      valid: true,
      length: 0,
      anchor: { status: "NONE" },
    });
  });

  it("keeps organisations on independent audit chains", async () => {
    await create(fixture);
    await create(other);
    await create(fixture);
    expect((await events(fixture.organizationId)).map((e) => e.seq)).toEqual([1, 2]);
    expect((await events(other.organizationId)).map((e) => e.seq)).toEqual([1]);
    expect((await verifyAuditChain(fixture.organizationId)).valid).toBe(true);
    expect((await verifyAuditChain(other.organizationId)).valid).toBe(true);
  });
});

// ---------------------------------------------------------------------------
describe("each operation produces exactly one event with the right result", () => {
  it("createRecord: one RECORD_CREATE SUCCESS carrying the admitting decision", async () => {
    let committed = 0;
    const { value: record, events: evs } = await added(() =>
      createRecord({
        actor: doctor,
        patientId: fixture.patientId,
        recordType: "DIAGNOSIS",
        payload: PAYLOAD,
        audit: {
          purpose: "TREATMENT",
          policy: "treatment-relationship",
          reason: "Active TREATING_PHYSICIAN relationship with the patient, for TREATMENT.",
          markCommitted: () => committed++,
        },
      }),
    );
    expect(committed).toBe(1);
    expect(evs).toHaveLength(1);
    expect(evs[0]).toMatchObject({
      action: "RECORD_CREATE",
      result: "SUCCESS",
      actorUserId: doctor.id,
      actorRole: "DOCTOR",
      organizationId: fixture.organizationId,
      targetType: "MedicalRecord",
      targetId: record.id,
      purpose: "TREATMENT",
      policy: "treatment-relationship",
    });
  });

  it("amendRecord: one RECORD_AMEND SUCCESS naming the NEW version", async () => {
    const v1 = await create();
    const { value: v2, events: evs } = await added(() =>
      amendRecord({ actor: doctor, recordId: v1.id, payload: { notes: PHI.amendedNotes } }),
    );
    expect(evs).toHaveLength(1);
    expect(evs[0]).toMatchObject({ action: "RECORD_AMEND", result: "SUCCESS", targetId: v2.id });
  });

  it("a create/amend refused before the transaction writes no service event", async () => {
    const { events: evs } = await added(async () => {
      await expect(
        createRecord({
          actor: doctor,
          patientId: "00000000-0000-4000-8000-000000000000",
          recordType: "DIAGNOSIS",
          payload: PAYLOAD,
        }),
      ).rejects.toThrow(/Patient not found/);
    });
    // The HTTP guard records this request as FAILURE (see e2e); the service
    // itself wrote nothing because nothing happened.
    expect(evs).toHaveLength(0);
  });

  it("getRecord ALLOW: one RECORD_READ ALLOW, committed before the payload is returned", async () => {
    const record = await create();
    let committed = 0;
    const { value: result, events: evs } = await added(() =>
      getRecord({
        actor: doctor,
        recordId: record.id,
        purpose: "TREATMENT",
        audit: { markCommitted: () => committed++ },
      }),
    );
    expect(result.allowed).toBe(true);
    expect(committed).toBe(1);
    expect(evs).toHaveLength(1);
    expect(evs[0]).toMatchObject({
      action: "RECORD_READ",
      result: "ALLOW",
      purpose: "TREATMENT",
      policy: "treatment-relationship",
      targetId: record.id,
    });
  });

  it("getRecord DENY (wrong purpose, no relationship, patient wrong purpose): one DENY each", async () => {
    const record = await create();
    for (const [actor, purpose, policy] of [
      [doctor, "RESEARCH", "treatment-relationship"],
      [labTech, "TREATMENT", "rbac-ceiling"],
      [patientUser, "TREATMENT", "patient-self-access"],
    ] as const) {
      const { value: result, events: evs } = await added(() =>
        getRecord({ actor, recordId: record.id, purpose }),
      );
      expect(result.allowed).toBe(false);
      expect(evs).toHaveLength(1);
      expect(evs[0]).toMatchObject({
        action: "RECORD_READ",
        result: "DENY",
        actorUserId: actor.id,
        purpose,
        policy,
        // Custodian's log, whoever the reader is.
        organizationId: fixture.organizationId,
      });
    }
  });

  it("a patient (no organisation) reading their own record lands in the record org's chain", async () => {
    const record = await create();
    const { events: evs } = await added(() =>
      getRecord({ actor: patientUser, recordId: record.id, purpose: "PATIENT_ACCESS" }),
    );
    expect(evs).toHaveLength(1);
    expect(evs[0]).toMatchObject({ actorRole: "PATIENT", result: "ALLOW", policy: "patient-self-access" });
  });

  it("a read of a record that does not exist is one DENY in the reader's org", async () => {
    const { events: evs } = await added(() =>
      getRecord({ actor: doctor, recordId: "00000000-0000-4000-8000-000000000000", purpose: "TREATMENT" }),
    );
    expect(evs).toHaveLength(1);
    expect(evs[0]).toMatchObject({ result: "DENY", targetId: "00000000-0000-4000-8000-000000000000" });
  });

  it("anchor signing (record chain and audit chain) is audited", async () => {
    await create();
    const r = await added(() => signChainHead(fixture.organizationId, actorOf(doctor)));
    expect(r.events).toHaveLength(1);
    expect(r.events[0]).toMatchObject({
      action: "RECORD_CHAIN_ANCHOR_SIGN",
      result: "SUCCESS",
      targetType: "RecordChain",
      targetId: fixture.organizationId,
    });
    const s = await added(() => signAuditHead(fixture.organizationId));
    expect(s.events).toHaveLength(1);
    expect(s.events[0]).toMatchObject({ action: "AUDIT_ANCHOR_SIGN", actorRole: "SYSTEM", actorUserId: null });
  });

  it("an event with no resolvable organisation goes to the unattributed store, not a chain", async () => {
    const before = await prisma.auditEvent.count();
    const result = await recordAuditEvent({
      ...ANONYMOUS_ACTOR,
      action: "LOGIN",
      result: "FAILURE",
      policy: "authentication",
      reason: "Invalid email or password.",
    });
    expect(result.kind).toBe("UNATTRIBUTED");
    expect(await prisma.auditEvent.count()).toBe(before);
    const row = await prisma.unattributedAuditEvent.findUniqueOrThrow({ where: { id: result.id } });
    expect(row).toMatchObject({ action: "LOGIN", result: "FAILURE", actorRole: "ANONYMOUS" });
  });

  it("a nonexistent target org falls back to the actor's org", async () => {
    const result = await recordAuditEvent({
      ...actorOf(doctor),
      action: "RECORD_CHAIN_VERIFY",
      targetType: "RecordChain",
      targetId: "00000000-0000-4000-8000-0000000000aa",
      targetOrganizationId: "00000000-0000-4000-8000-0000000000aa",
      result: "DENY",
      policy: "chain-integrity-audit",
      reason: "Only the organisation's own staff may verify its chain.",
    });
    expect(result).toMatchObject({ kind: "CHAINED", organizationId: fixture.organizationId });
  });

  it("an organisation without a signing key fails closed: no unsigned event, no fallback", async () => {
    const keyless = await prisma.organization.create({
      data: { id: crypto.randomUUID(), name: "Keyless test org", type: OrganizationType.CLINIC },
    });
    try {
      await expect(
        recordAuditEvent({
          actorUserId: null,
          actorRole: "SYSTEM",
          actorOrganizationId: keyless.id,
          action: "AUDIT_LOG_LIST",
          result: "ALLOW",
        }),
      ).rejects.toBeInstanceOf(AuditWriteError);
      expect(await prisma.auditEvent.count({ where: { organizationId: keyless.id } })).toBe(0);
      expect(await prisma.unattributedAuditEvent.count()).toBe(0);
    } finally {
      await prisma.organization.delete({ where: { id: keyless.id } });
    }
  });
});

// ---------------------------------------------------------------------------
describe("closed, PHI-free event shape", () => {
  const base = { ...ANONYMOUS_ACTOR, action: "LOGIN", result: "FAILURE" } as const;

  it.each([
    ["a free-form metadata payload", { ...base, metadata: { diagnosis: PHI.diagnosis } }],
    ["a details field", { ...base, details: PHI.notes }],
    ["a non-UUID target id (smuggled text)", { ...base, targetType: "MedicalRecord", targetId: PHI.medication }],
    ["prose in the policy field", { ...base, policy: PHI.diagnosis }],
    ["an over-long reason", { ...base, reason: "x".repeat(301) }],
    ["control characters in the reason", { ...base, reason: "line1\nline2" }],
    ["an unknown action", { ...base, action: "EXPORT_EVERYTHING" }],
    ["targetId without targetType", { ...base, targetId: crypto.randomUUID() }],
  ])("rejects %s", async (_label, input) => {
    await expect(recordAuditEvent(input as never)).rejects.toBeInstanceOf(AuditWriteError);
    expect(await prisma.unattributedAuditEvent.count()).toBe(0);
  });

  it("the database CHECKs refuse prose in policy/reason even on a raw INSERT", async () => {
    await expect(
      prisma.$executeRawUnsafe(
        `INSERT INTO audit_unattributed_events (id, "actorRole", action, result, policy, timestamp)
         VALUES (gen_random_uuid(), 'ANONYMOUS', 'LOGIN', 'FAILURE', $1, now())`,
        PHI.diagnosis,
      ),
    ).rejects.toThrow(/policy_slug|check constraint/i);
    await expect(
      prisma.$executeRawUnsafe(
        `INSERT INTO audit_unattributed_events (id, "actorRole", action, result, reason, timestamp)
         VALUES (gen_random_uuid(), 'ANONYMOUS', 'LOGIN', 'FAILURE', $1, now())`,
        `${PHI.notes}\n`,
      ),
    ).rejects.toThrow(/reason_bounded|check constraint/i);
  });

  it("PHI: a full clinical flow leaves none of its clinical strings in any audit table", async () => {
    const record = await create();
    await getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" });
    await getRecord({ actor: patientUser, recordId: record.id, purpose: "PATIENT_ACCESS" });
    await getRecord({ actor: labTech, recordId: record.id, purpose: "TREATMENT" });
    const v2 = await amendRecord({ actor: doctor, recordId: record.id, payload: { notes: PHI.amendedNotes } });
    await getRecord({ actor: doctor, recordId: v2.id, purpose: "TREATMENT" });
    await signAuditHead(fixture.organizationId);

    const profile = await prisma.patientProfile.findUniqueOrThrow({ where: { id: fixture.patientId } });
    const dump = (await dumpAuditTables()).toLowerCase();
    expect(dump.length).toBeGreaterThan(0);
    expect(await eventCount()).toBe(7);

    const forbidden = [
      PHI.diagnosis,
      PHI.medication,
      PHI.notes,
      PHI.amendedNotes,
      "zebra",
      "quinolone",
      "phi-",
      profile.givenName,
      profile.familyName,
      profile.mrn,
      profile.dateOfBirth.toISOString().slice(0, 10),
      // Not PHI by itself, but the audit row must not link a read to a patient.
      fixture.patientId,
    ];
    // Token-boundary match: a short name like "Ada" is otherwise found inside
    // hex hashes and signatures ("...0ada9...") - a false positive.
    const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    for (const needle of forbidden) {
      const pattern = new RegExp(`(^|[^a-z0-9])${escape(needle.toLowerCase())}([^a-z0-9]|$)`);
      expect(`${needle}: ${pattern.test(dump)}`).toBe(`${needle}: false`);
    }
    // And the raw-substring check for every needle long enough not to occur
    // in hex by chance.
    for (const needle of forbidden.filter((n) => n.length >= 8)) {
      expect(`${needle}: ${dump.includes(needle.toLowerCase())}`).toBe(`${needle}: false`);
    }
  });
});

// ---------------------------------------------------------------------------
describe("tampering with a middle event directly in SQL", () => {
  async function chainOf5() {
    const record = await create();
    await getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" });
    await getRecord({ actor: labTech, recordId: record.id, purpose: "TREATMENT" }); // seq 3: DENY
    await getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" });
    await amendRecord({ actor: doctor, recordId: record.id, payload: { notes: PHI.amendedNotes } });
    return events();
  }

  it("names the exact broken event, fails its signature, breaks the next link and the anchor", async () => {
    const rows = await chainOf5();
    await signAuditHead(fixture.organizationId); // anchor over 5, event 6
    const victim = rows[2]!;
    expect(victim.result).toBe("DENY");

    // Cover up a refused access: DENY -> ALLOW.
    await asAuditTableOwner(async (tx) => {
      await tx.$executeRawUnsafe(`UPDATE audit_events SET result = 'ALLOW' WHERE id = $1::uuid`, victim.id);
    });
    expect((await triggerStates()).audit_events_append_only_trigger).toBe("O");

    const report = await verifyAuditChain(fixture.organizationId);
    expect(report.valid).toBe(false);
    expect(report.firstBrokenEvent).toMatchObject({
      position: 3,
      seq: 3,
      eventId: victim.id,
      action: "RECORD_READ",
    });
    expect(report.firstBrokenEvent!.failures).toEqual(
      expect.arrayContaining(["EVENT_HASH_MISMATCH", "SIGNATURE_INVALID"]),
    );
    expect(report.events[0]!.failures).toEqual([]);
    expect(report.events[1]!.failures).toEqual([]);
    expect(report.events[3]).toEqual({ seq: 4, eventId: rows[3]!.id, failures: ["BROKEN_LINK"] });
    expect(report.anchor.status).toBe("HEAD_MISMATCH");
    expect(report.anchor.signatureValid).toBe(true);

    const tampered = await prisma.auditEvent.findUniqueOrThrow({ where: { id: victim.id }, select: AUDIT_EVENT_SELECT });
    expect(await verifyAuditEventSignature(tampered)).toBe(false);
  });

  it("an attacker who recomputes the whole chain passes the links but not the signatures or anchor", async () => {
    const rows = await chainOf5();
    const anchor = await signAuditHead(fixture.organizationId);
    const victim = rows[2]!;

    await asAuditTableOwner(async (tx) => {
      await tx.$executeRawUnsafe(`UPDATE audit_events SET result = 'ALLOW' WHERE id = $1::uuid`, victim.id);
      // Re-link and re-hash every event from the victim onward, then the head.
      const all = await tx.auditEvent.findMany({
        where: { organizationId: fixture.organizationId },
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
        fixture.organizationId,
      );
    });

    const report = await verifyAuditChain(fixture.organizationId);
    for (const check of report.events) {
      expect(check.failures).not.toContain("BROKEN_LINK");
      expect(check.failures).not.toContain("EVENT_HASH_MISMATCH");
    }
    expect(report.storedHeadMatches).toBe(true);
    expect(report.valid).toBe(false);
    // Victim and every re-linked successor fail their signatures.
    expect(report.firstBrokenEvent).toMatchObject({ seq: 3, failures: ["SIGNATURE_INVALID"] });
    expect(report.events.slice(3).every((e) => e.failures.includes("SIGNATURE_INVALID"))).toBe(true);
    expect(report.anchor.status).toBe("HEAD_MISMATCH");
    expect(report.anchor.anchoredHeadHash).toBe(anchor.headHash);
  });

  it("detects deletion of the newest events through the anchor", async () => {
    const rows = await chainOf5();
    await signAuditHead(fixture.organizationId); // anchor count 5, event 6
    await asAuditTableOwner(async (tx) => {
      await tx.$executeRawUnsafe(
        `DELETE FROM audit_events WHERE "organizationId" = $1::uuid AND seq >= 5`,
        fixture.organizationId,
      );
      await tx.$executeRawUnsafe(
        `UPDATE audit_heads SET "headHash" = $1, count = 4 WHERE "organizationId" = $2::uuid`,
        rows[3]!.eventHash,
        fixture.organizationId,
      );
    });
    const report = await verifyAuditChain(fixture.organizationId);
    expect(report.firstBrokenEvent).toBeNull();
    expect(report.storedHeadMatches).toBe(true);
    expect(report.anchor.status).toBe("COUNT_EXCEEDS_CHAIN");
    expect(report.valid).toBe(false);
  });

  it("a missing signature is INVALID, never 'unsigned' (and the CHECK refuses storing one)", async () => {
    const [row] = await chainOf5();
    expect(await verifyAuditEventSignature({ ...row!, signature: new Uint8Array(0) })).toBe(false);
    await expect(
      asAuditTableOwner(async (tx) => {
        await tx.$executeRawUnsafe(`UPDATE audit_events SET signature = ''::bytea WHERE id = $1::uuid`, row!.id);
      }),
    ).rejects.toThrow(/audit_events_signature_ed25519|check constraint/i);
  });
});

// ---------------------------------------------------------------------------
describe("audit events are not editable by the application role", () => {
  it("refuses a signature swap, through Prisma and raw SQL", async () => {
    await create();
    await create();
    const [e1, e2] = await events();
    await expect(
      prisma.auditEvent.update({ where: { id: e2!.id }, data: { signature: new Uint8Array(e1!.signature) } }),
    ).rejects.toThrow(/append-only/i);
    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE audit_events SET signature = (SELECT signature FROM audit_events WHERE id = $1::uuid) WHERE id = $2::uuid`,
        e1!.id,
        e2!.id,
      ),
    ).rejects.toThrow(/append-only/i);
    expect((await verifyAuditChain(fixture.organizationId)).valid).toBe(true);
  });

  it("refuses UPDATE and DELETE on every audit table; the head only moves forward", async () => {
    await create();
    const anchor = await signAuditHead(fixture.organizationId);
    const [event] = await events();
    const unattributed = await recordAuditEvent({ ...ANONYMOUS_ACTOR, action: "LOGOUT", result: "FAILURE" });

    await expect(prisma.auditEvent.update({ where: { id: event!.id }, data: { result: "ALLOW" } })).rejects.toThrow(/append-only/i);
    await expect(prisma.auditEvent.delete({ where: { id: event!.id } })).rejects.toThrow(/append-only/i);
    await expect(prisma.$executeRawUnsafe(`DELETE FROM audit_events`)).rejects.toThrow(/append-only/i);
    await expect(prisma.auditAnchor.update({ where: { id: anchor.id }, data: { count: 99 } })).rejects.toThrow(/append-only/i);
    await expect(prisma.auditAnchor.delete({ where: { id: anchor.id } })).rejects.toThrow(/append-only/i);
    await expect(
      prisma.unattributedAuditEvent.update({ where: { id: unattributed.id }, data: { result: "SUCCESS" } }),
    ).rejects.toThrow(/append-only/i);
    await expect(prisma.unattributedAuditEvent.delete({ where: { id: unattributed.id } })).rejects.toThrow(/append-only/i);
    await expect(
      prisma.auditHead.update({ where: { organizationId: fixture.organizationId }, data: { count: 1 } }),
    ).rejects.toThrow(/forward-only/i);
    await expect(
      prisma.auditHead.delete({ where: { organizationId: fixture.organizationId } }),
    ).rejects.toThrow(/forward-only/i);
  });

  it("refuses an unsigned or unchained raw INSERT", async () => {
    await create();
    await expect(
      prisma.$executeRawUnsafe(
        `INSERT INTO audit_events (id, "organizationId", seq, "actorRole", action, result, timestamp,
           "previousHash", "eventHash", "signingKeyRef", "keyVersion")
         SELECT gen_random_uuid(), "organizationId", 99, "actorRole", action, result, timestamp,
           "eventHash", "eventHash", "signingKeyRef", "keyVersion" FROM audit_events LIMIT 1`,
      ),
    ).rejects.toThrow(/signature|null value/i);
  });

  it("exposes no update/delete function and no HTTP route that writes events", async () => {
    const surface = Object.keys(await import("./index"));
    for (const name of surface) expect(name).not.toMatch(/update|delete|edit|remove|patch/i);

    const strip = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir)) {
        const path = join(dir, entry);
        if (statSync(path).isDirectory()) walk(path);
        else if (/\.tsx?$/.test(entry) && !entry.endsWith(".test.ts")) files.push(path);
      }
    };
    walk("src/lib");
    walk("src/app");
    for (const path of files) {
      const code = strip(readFileSync(path, "utf8"));
      for (const call of [
        "auditEvent.update",
        "auditEvent.delete",
        "auditEvent.upsert",
        "auditAnchor.update",
        "auditAnchor.delete",
        "unattributedAuditEvent.update",
        "unattributedAuditEvent.delete",
      ]) {
        expect(`${path} contains ${call}: ${code.includes(call)}`).toBe(`${path} contains ${call}: false`);
      }
    }
    const auditRoutes = files.filter((f) => f.includes("/audit/") && f.endsWith("route.ts"));
    expect(auditRoutes.length).toBe(2);
    for (const path of auditRoutes) {
      expect(readFileSync(path, "utf8")).not.toMatch(/export const (POST|PUT|PATCH|DELETE)\b/);
    }
  });
});

// ---------------------------------------------------------------------------
describe("FAIL-CLOSED: an audit write failure releases nothing and commits nothing", () => {
  async function snapshot() {
    const [records, chainHead, auditHead, auditEvents] = await Promise.all([
      prisma.medicalRecord.count(),
      prisma.chainHead.findUnique({ where: { organizationId: fixture.organizationId } }),
      prisma.auditHead.findUnique({ where: { organizationId: fixture.organizationId } }),
      prisma.auditEvent.count(),
    ]);
    return { records, chainHead, auditHead, auditEvents };
  }

  it("getRecord ALLOW: throws AuditWriteError and returns no clinical data", async () => {
    const record = await create();
    let result: unknown = "not-set";
    const error = await withAuditWritesFailing(async () =>
      getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" }).then(
        (value) => {
          result = value;
          return null;
        },
        (err: unknown) => err,
      ),
    );
    expect(error).toBeInstanceOf(AuditWriteError);
    expect(result).toBe("not-set");
    expect(JSON.stringify(error)).not.toContain(PHI.diagnosis);
    // Afterwards it works again, with exactly one event for the good read.
    const ok = await added(() => getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" }));
    expect(ok.value.allowed).toBe(true);
    expect(ok.events).toHaveLength(1);
  });

  it("getRecord DENY: also fails (no silent drop)", async () => {
    const record = await create();
    await withAuditWritesFailing(async () => {
      await expect(getRecord({ actor: labTech, recordId: record.id, purpose: "TREATMENT" })).rejects.toBeInstanceOf(
        AuditWriteError,
      );
    });
  });

  it("createRecord: rolls back completely - no record row, no head advanced", async () => {
    await create(); // so both heads exist
    const before = await snapshot();
    await withAuditWritesFailing(async () => {
      await expect(create()).rejects.toBeInstanceOf(AuditWriteError);
    });
    expect(await snapshot()).toEqual(before);
    expect((await verifyChain(fixture.organizationId)).valid).toBe(true);
    expect((await verifyAuditChain(fixture.organizationId)).valid).toBe(true);
  });

  it("createRecord on a brand-new chain: not even the genesis heads survive", async () => {
    await withAuditWritesFailing(async () => {
      await expect(create()).rejects.toBeInstanceOf(AuditWriteError);
    });
    expect(await snapshot()).toEqual({ records: 0, chainHead: null, auditHead: null, auditEvents: 0 });
  });

  it("amendRecord: rolls back completely; the predecessor can still be amended afterwards", async () => {
    const v1 = await create();
    const before = await snapshot();
    await withAuditWritesFailing(async () => {
      await expect(
        amendRecord({ actor: doctor, recordId: v1.id, payload: { notes: PHI.amendedNotes } }),
      ).rejects.toBeInstanceOf(AuditWriteError);
    });
    expect(await snapshot()).toEqual(before);
    const v2 = await amendRecord({ actor: doctor, recordId: v1.id, payload: { notes: PHI.amendedNotes } });
    expect(v2.version).toBe(2);
  });

  it("signChainHead / signAuditHead: no anchor commits without its event", async () => {
    await create();
    await withAuditWritesFailing(async () => {
      await expect(signChainHead(fixture.organizationId)).rejects.toBeInstanceOf(AuditWriteError);
      await expect(signAuditHead(fixture.organizationId)).rejects.toBeInstanceOf(AuditWriteError);
    });
    expect(await prisma.signedAnchor.count()).toBe(0);
    expect(await prisma.auditAnchor.count()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Concurrency: LIVE Postgres, real row locks, no mocks.
// ---------------------------------------------------------------------------
async function assertLinearAuditChain(expected: number, organizationId = fixture.organizationId) {
  const rows = await events(organizationId);
  expect(rows).toHaveLength(expected);
  expect(rows.map((r) => r.seq)).toEqual(Array.from({ length: expected }, (_, i) => i + 1));
  expect(new Set(rows.map((r) => r.previousHash)).size).toBe(expected); // no fork
  const head = await prisma.auditHead.findUniqueOrThrow({ where: { organizationId } });
  expect(head.count).toBe(expected);
  expect(head.headHash).toBe(rows.at(-1)!.eventHash);
  const report = await verifyAuditChain(organizationId);
  expect(report.valid).toBe(true);
  return rows;
}

describe("concurrency (live Postgres on :5435)", () => {
  it(
    "concurrent creates, allowed reads and denials on one org: no deadlock, no fork, one event each",
    async () => {
      const seed = await Promise.all([create(), create()]);
      const ops: Array<() => Promise<unknown>> = [];
      for (let i = 0; i < 10; i++) ops.push(() => create(fixture, { notes: `${PHI.notes} ${i}` }));
      for (let i = 0; i < 10; i++)
        ops.push(() => getRecord({ actor: doctor, recordId: seed[i % 2]!.id, purpose: "TREATMENT" }));
      for (let i = 0; i < 10; i++)
        ops.push(() => getRecord({ actor: labTech, recordId: seed[i % 2]!.id, purpose: "TREATMENT" }));
      for (let i = 0; i < 4; i++)
        ops.push(() => getRecord({ actor: doctor, recordId: seed[i % 2]!.id, purpose: "RESEARCH" }));
      ops.push(() => signChainHead(fixture.organizationId));
      ops.push(() => signAuditHead(fixture.organizationId));

      const started = Date.now();
      const results = await Promise.allSettled(ops.map((op) => op()));
      const elapsed = Date.now() - started;
      expect(results.filter((r) => r.status === "rejected")).toEqual([]);

      // 2 seed creates + 36 ops, each exactly one event.
      const rows = await assertLinearAuditChain(2 + ops.length);
      const count = (action: string, result: string) =>
        rows.filter((r) => r.action === action && r.result === result).length;
      expect(count("RECORD_CREATE", "SUCCESS")).toBe(12);
      expect(count("RECORD_READ", "ALLOW")).toBe(10);
      expect(count("RECORD_READ", "DENY")).toBe(14);
      expect(count("RECORD_CHAIN_ANCHOR_SIGN", "SUCCESS")).toBe(1);
      expect(count("AUDIT_ANCHOR_SIGN", "SUCCESS")).toBe(1);

      const recordReport = await verifyChain(fixture.organizationId);
      expect(recordReport).toMatchObject({ valid: true, length: 12 });
      console.info(
        `[concurrency] ${ops.length} concurrent ops (10 creates, 10 allowed reads, 14 denials, 2 anchors) ` +
          `on live Postgres: ${rows.length} audit events seq 1..${rows.length}, record chain 12 valid, ` +
          `audit chain valid, ${elapsed}ms`,
      );
    },
    60_000,
  );

  it(
    "lock order: a read never waits on the record head; a create waiting on the audit head cannot deadlock a read",
    async () => {
      const [seedRecord] = await Promise.all([create()]);

      // (a) Hold the RECORD chain head. Reads complete; a create waits.
      let releaseRecord!: () => void;
      let recordHeld!: () => void;
      const recordLocked = new Promise<void>((r) => (recordHeld = r));
      const recordGate = new Promise<void>((r) => (releaseRecord = r));
      const recordHolder = prisma.$transaction(
        async (tx) => {
          await lockChainHead(tx, fixture.organizationId);
          recordHeld();
          await recordGate;
        },
        { timeout: 30_000 },
      );
      await recordLocked;
      let createDone = false;
      const pendingCreate = create().then((r) => ((createDone = true), r));
      const read = await getRecord({ actor: doctor, recordId: seedRecord!.id, purpose: "TREATMENT" });
      expect(read.allowed).toBe(true); // completed while the record head is held
      await new Promise((r) => setTimeout(r, 300));
      expect(createDone).toBe(false);
      releaseRecord();
      await recordHolder;
      await pendingCreate;

      // (b) Hold the AUDIT head. A create takes the record head, then queues
      // on the audit head; reads queue on the audit head too. Released, all
      // finish. If any path took audit-then-record, this would deadlock.
      let releaseAudit!: () => void;
      let auditHeld!: () => void;
      const auditLocked = new Promise<void>((r) => (auditHeld = r));
      const auditGate = new Promise<void>((r) => (releaseAudit = r));
      const auditHolder = prisma.$transaction(
        async (tx) => {
          await lockAuditHead(tx, fixture.organizationId);
          auditHeld();
          await auditGate;
        },
        { timeout: 30_000 },
      );
      await auditLocked;
      const racing = [
        create(),
        create(),
        getRecord({ actor: doctor, recordId: seedRecord!.id, purpose: "TREATMENT" }),
        getRecord({ actor: labTech, recordId: seedRecord!.id, purpose: "TREATMENT" }),
        create(),
        getRecord({ actor: doctor, recordId: seedRecord!.id, purpose: "TREATMENT" }),
      ];
      await new Promise((r) => setTimeout(r, 500));
      const [waiting] = await prisma.$queryRaw<{ n: number }[]>`
        SELECT count(*)::int AS n FROM pg_locks WHERE NOT granted
      `;
      expect(waiting!.n).toBeGreaterThan(0);
      releaseAudit();
      await auditHolder;
      const settled = await Promise.allSettled(racing);
      expect(settled.filter((r) => r.status === "rejected")).toEqual([]);

      // seed create + (a) read + (a) create + 6 racing ops
      await assertLinearAuditChain(1 + 1 + 1 + 6);
      expect((await verifyChain(fixture.organizationId)).valid).toBe(true);
    },
    60_000,
  );

  it("listAuditEvents paginates newest-first without gaps or overlap", async () => {
    for (let i = 0; i < 5; i++) await create();
    const p1 = await listAuditEvents({ organizationId: fixture.organizationId, limit: 2 });
    const p2 = await listAuditEvents({ organizationId: fixture.organizationId, limit: 2, before: p1.nextCursor });
    const p3 = await listAuditEvents({ organizationId: fixture.organizationId, limit: 2, before: p2.nextCursor });
    expect([...p1.events, ...p2.events, ...p3.events].map((e) => e.seq)).toEqual([5, 4, 3, 2, 1]);
    expect(p3.nextCursor).toBeNull();
    expect(p1.total).toBe(5);
  });
});
