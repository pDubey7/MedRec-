import { readFileSync } from "node:fs";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { Role } from "@/generated/prisma/enums";
import { computeRecordHashHex, GENESIS_HASH } from "@/lib/chain";
import { DecryptionError, getKms } from "@/lib/crypto";
import { prisma } from "@/lib/db";
import { asTableOwner, triggerStates } from "@/test-support/attacker";
import {
  createChainFixture,
  truncateRecordTables,
  type ChainFixture,
} from "@/test-support/chain-fixtures";

import {
  amendRecord,
  createRecord,
  getRecord,
  listVersions,
  RecordError,
  verifyStoredContentHash,
} from "./service";
import type { ClinicalPayload } from "./schemas";
import type { RecordActor } from "./types";

/**
 * Integration tests against the running dev Postgres.
 *
 * They need the seeded fixtures (`npm run db:seed`): a lab tech with no care
 * relationship, and the patient. The DOCTOR comes from `createChainFixture`:
 * records are now signed at insert by the author's organisation key, and the
 * seeded hospital's key lives in the dev keystore, which the test KMS (fresh
 * master key, throwaway keystore) cannot open. The fixture doctor belongs to a
 * test org whose key the test KMS minted, and has the same TREATING_PHYSICIAN
 * relationship to the patient the seeded doctor has.
 *
 * Cleanup uses TRUNCATE rather than DELETE, because DELETE is refused by the
 * append-only trigger. That is the intended escape hatch: TRUNCATE is a
 * table-owner privilege the application role would not hold in production.
 */

let fixture: ChainFixture;
let doctor: RecordActor;
let labTech: RecordActor;
let patientUser: RecordActor;
let patientId: string;

const V1_PAYLOAD: ClinicalPayload = {
  diagnosis: "Type 2 diabetes mellitus",
  prescriptions: [{ medication: "metformin", doseMg: 10, frequency: "BD" }],
  notes: "Patient reports mild fatigue. Review in six weeks.",
};

/** The amendment under test: 10mg -> 20mg. */
const V2_PAYLOAD: ClinicalPayload = {
  diagnosis: "Type 2 diabetes mellitus",
  prescriptions: [{ medication: "metformin", doseMg: 20, frequency: "BD" }],
  notes: "Dose increased to 20mg after review. Patient tolerating well.",
};

async function actorFor(email: string): Promise<RecordActor> {
  const user = await prisma.user.findUniqueOrThrow({
    where: { email },
    select: { id: true, role: true, organizationId: true },
  });
  return { id: user.id, role: user.role, organizationId: user.organizationId };
}

beforeAll(async () => {
  await truncateRecordTables();
  fixture = await createChainFixture("records");
  doctor = fixture.doctor;
  labTech = await actorFor("labtech@medrec.local");
  patientUser = await actorFor("patient@medrec.local");

  const profile = await prisma.patientProfile.findFirstOrThrow({
    select: { id: true },
    orderBy: { createdAt: "asc" },
  });
  patientId = profile.id;
});

afterAll(async () => {
  await fixture.teardown();
  await prisma.$disconnect();
});

describe("createRecord", () => {
  it("round-trips a clinical payload through envelope encryption", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    const result = await getRecord({
      actor: doctor,
      recordId: record.id,
      purpose: "TREATMENT",
    });

    expect(result.allowed).toBe(true);
    if (!result.allowed) return;
    expect(result.payload).toEqual(V1_PAYLOAD);
  });

  it("starts at version 1, already chained and signed on insert", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "CONSULTATION_NOTE",
      payload: { notes: "Initial consultation." },
    });

    expect(record.version).toBe(1);
    expect(record.previousVersionId).toBeNull();
    // No unsigned state exists: the returned row is fully attested.
    expect(record.previousHash).toMatch(/^[0-9a-f]{64}$/);
    expect(record.recordHash).toMatch(/^[0-9a-f]{64}$/);
    expect(record.signature).toMatch(/^[0-9a-f]{128}$/);
    expect(record.signingKeyRef).toMatch(/^kms:\/\//);
    expect(record.keyVersion).toBe(1);
    expect(record.chainSeq).toBeGreaterThanOrEqual(1);
    if (record.chainSeq === 1) expect(record.previousHash).toBe(GENESIS_HASH);
  });

  it("stores nothing clinically sensitive in a queryable column", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    const row = await prisma.medicalRecord.findUniqueOrThrow({
      where: { id: record.id },
    });

    // Every plaintext column, serialised together.
    const queryable = JSON.stringify({
      id: row.id,
      patientId: row.patientId,
      organizationId: row.organizationId,
      doctorId: row.doctorId,
      version: row.version,
      recordType: row.recordType,
      contentHash: row.contentHash,
      previousVersionId: row.previousVersionId,
      timestamp: row.timestamp,
      createdBy: row.createdBy,
    });

    for (const secret of ["diabetes", "metformin", "fatigue", "Type 2"]) {
      expect(queryable).not.toContain(secret);
    }
  });

  it("computes a content hash that verifies against the stored row", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    expect(await verifyStoredContentHash(record.id)).toBe(true);
    expect(record.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("rejects an unknown patient", async () => {
    await expect(
      createRecord({
        actor: doctor,
        patientId: "00000000-0000-4000-8000-000000000000",
        recordType: "DIAGNOSIS",
        payload: V1_PAYLOAD,
      }),
    ).rejects.toThrow(RecordError);
  });
});

describe("createRecord: the DEK never escapes", () => {
  it("does not appear in the returned metadata or the stored row", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    const row = await prisma.medicalRecord.findUniqueOrThrow({
      where: { id: record.id },
    });

    // Recover the DEK independently, the way the earlier envelope check did.
    const dek = await getKms().unwrap(
      Buffer.from(row.wrappedDek).toString("utf8"),
    );

    const returned = JSON.stringify(record);
    const stored = JSON.stringify({
      ...row,
      encryptedPayload: Buffer.from(row.encryptedPayload).toString("base64"),
      wrappedDek: Buffer.from(row.wrappedDek).toString("base64"),
      iv: Buffer.from(row.iv).toString("base64"),
      authTag: Buffer.from(row.authTag).toString("base64"),
    });

    for (const encoding of ["base64", "hex", "latin1"] as const) {
      const needle = dek.toString(encoding);
      expect(returned).not.toContain(needle);
      expect(stored).not.toContain(needle);
    }

    // And the returned metadata carries no key material of any kind.
    expect(returned).not.toContain("wrappedDek");
    expect(returned).not.toContain("encryptedPayload");
  });

  it("uses a distinct DEK per record", async () => {
    const first = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });
    const second = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    const [a, b] = await Promise.all([
      prisma.medicalRecord.findUniqueOrThrow({ where: { id: first.id } }),
      prisma.medicalRecord.findUniqueOrThrow({ where: { id: second.id } }),
    ]);

    const dekA = await getKms().unwrap(Buffer.from(a.wrappedDek).toString("utf8"));
    const dekB = await getKms().unwrap(Buffer.from(b.wrappedDek).toString("utf8"));

    expect(dekA.equals(dekB)).toBe(false);
    // Identical plaintext must not produce identical ciphertext.
    expect(Buffer.from(a.encryptedPayload).equals(Buffer.from(b.encryptedPayload))).toBe(false);
  });
});

describe("amendRecord: versioning without mutation", () => {
  it("creates v2 and leaves v1 byte-identical", async () => {
    const v1 = await createRecord({
      actor: doctor,
      patientId,
      recordType: "PRESCRIPTION",
      payload: V1_PAYLOAD,
    });

    const before = await prisma.medicalRecord.findUniqueOrThrow({
      where: { id: v1.id },
    });

    const v2 = await amendRecord({
      actor: doctor,
      recordId: v1.id,
      payload: V2_PAYLOAD,
    });

    expect(v2.id).not.toBe(v1.id);
    expect(v2.version).toBe(2);
    expect(v2.previousVersionId).toBe(v1.id);

    const after = await prisma.medicalRecord.findUniqueOrThrow({
      where: { id: v1.id },
    });

    // v1 must be untouched, byte for byte.
    expect(Buffer.from(after.encryptedPayload).equals(Buffer.from(before.encryptedPayload))).toBe(true);
    expect(Buffer.from(after.wrappedDek).equals(Buffer.from(before.wrappedDek))).toBe(true);
    expect(Buffer.from(after.iv).equals(Buffer.from(before.iv))).toBe(true);
    expect(Buffer.from(after.authTag).equals(Buffer.from(before.authTag))).toBe(true);
    expect(after.contentHash).toBe(before.contentHash);
    expect(after.version).toBe(1);
    expect(after.timestamp.getTime()).toBe(before.timestamp.getTime());
  });

  it("preserves the 10mg dose on v1 while v2 reads 20mg", async () => {
    const v1 = await createRecord({
      actor: doctor,
      patientId,
      recordType: "PRESCRIPTION",
      payload: V1_PAYLOAD,
    });
    const v2 = await amendRecord({
      actor: doctor,
      recordId: v1.id,
      payload: V2_PAYLOAD,
    });

    const readV1 = await getRecord({
      actor: doctor,
      recordId: v1.id,
      purpose: "TREATMENT",
    });
    const readV2 = await getRecord({
      actor: doctor,
      recordId: v2.id,
      purpose: "TREATMENT",
    });

    expect(readV1.allowed && readV2.allowed).toBe(true);
    if (!readV1.allowed || !readV2.allowed) return;

    expect(readV1.payload.prescriptions?.[0]?.doseMg).toBe(10);
    expect(readV2.payload.prescriptions?.[0]?.doseMg).toBe(20);
  });

  it("both versions verify their own content hash", async () => {
    const v1 = await createRecord({
      actor: doctor,
      patientId,
      recordType: "PRESCRIPTION",
      payload: V1_PAYLOAD,
    });
    const v2 = await amendRecord({
      actor: doctor,
      recordId: v1.id,
      payload: V2_PAYLOAD,
    });

    expect(await verifyStoredContentHash(v1.id)).toBe(true);
    expect(await verifyStoredContentHash(v2.id)).toBe(true);
  });

  it("returns the whole chain oldest-first", async () => {
    const v1 = await createRecord({
      actor: doctor,
      patientId,
      recordType: "PRESCRIPTION",
      payload: V1_PAYLOAD,
    });
    const v2 = await amendRecord({ actor: doctor, recordId: v1.id, payload: V2_PAYLOAD });
    const v3 = await amendRecord({
      actor: doctor,
      recordId: v2.id,
      payload: { ...V2_PAYLOAD, notes: "Third revision." },
    });

    // The chain is reachable from any member, not just the head.
    for (const entryPoint of [v1.id, v2.id, v3.id]) {
      const chain = await listVersions(entryPoint);
      expect(chain.map((entry) => entry.version)).toEqual([1, 2, 3]);
      expect(chain.map((entry) => entry.id)).toEqual([v1.id, v2.id, v3.id]);
    }
  });

  it("refuses to fork: a superseded version cannot be amended again", async () => {
    const v1 = await createRecord({
      actor: doctor,
      patientId,
      recordType: "PRESCRIPTION",
      payload: V1_PAYLOAD,
    });
    await amendRecord({ actor: doctor, recordId: v1.id, payload: V2_PAYLOAD });

    await expect(
      amendRecord({ actor: doctor, recordId: v1.id, payload: V2_PAYLOAD }),
    ).rejects.toThrow(/already been superseded/);
  });

  it("rejects amending an unknown record", async () => {
    await expect(
      amendRecord({
        actor: doctor,
        recordId: "00000000-0000-4000-8000-000000000000",
        payload: V2_PAYLOAD,
      }),
    ).rejects.toThrow(RecordError);
  });
});

describe("append-only: in-place update is unexpressible", () => {
  it("exposes no update or delete function on the service surface", async () => {
    const service: Record<string, unknown> = await import("./service");

    for (const forbidden of [
      "updateRecord",
      "update",
      "deleteRecord",
      "delete",
      "patchRecord",
      "setPayload",
    ]) {
      expect(service[forbidden]).toBeUndefined();
    }

    expect(Object.keys(service).sort()).toEqual([
      "RecordError",
      "amendRecord",
      "createRecord",
      "getRecord",
      "listVersions",
      "verifyStoredContentHash",
    ]);
  });

  it("never calls a Prisma mutation other than create, anywhere in the records layer", () => {
    const sources = [
      "src/lib/records/service.ts",
      "src/app/api/records/route.ts",
      "src/app/api/records/[recordId]/route.ts",
      "src/app/api/records/[recordId]/amend/route.ts",
      "src/app/api/records/[recordId]/versions/route.ts",
      "src/app/api/records/[recordId]/signature/route.ts",
      "src/app/api/organizations/[organizationId]/chain/verify/route.ts",
      "src/lib/chain/append.ts",
      "src/lib/chain/anchor.ts",
      "src/lib/chain/head.ts",
      "src/lib/chain/verify.ts",
      "src/lib/chain/record-hash.ts",
    ];

    /**
     * Comments are stripped first: the documentation deliberately NAMES the
     * forbidden calls in order to explain the rule, and a naive substring scan
     * would flag that prose. The check has to apply to executable code.
     */
    const stripComments = (source: string): string =>
      source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");

    for (const path of sources) {
      const code = stripComments(readFileSync(path, "utf8"));
      for (const call of [
        "medicalRecord.update",
        "medicalRecord.updateMany",
        "medicalRecord.delete",
        "medicalRecord.deleteMany",
        "medicalRecord.upsert",
      ]) {
        expect(`${path} contains ${call}: ${code.includes(call)}`).toBe(
          `${path} contains ${call}: false`,
        );
      }
    }
  });

  it("is refused by the database even when Prisma is used directly", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    // Bypass the service entirely: this is what a careless future caller,
    // or a compromised code path, would do.
    await expect(
      prisma.medicalRecord.update({
        where: { id: record.id },
        data: { encryptedPayload: new Uint8Array([1, 2, 3]) },
      }),
    ).rejects.toThrow(/append-only/i);

    await expect(
      prisma.medicalRecord.delete({ where: { id: record.id } }),
    ).rejects.toThrow(/append-only/i);

    // And the row is intact afterwards.
    expect(await verifyStoredContentHash(record.id)).toBe(true);
  });

  it("treats the attestation columns as already written: the insert was the one write", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    // Signed on insert, so the write-once carve-out has nothing left to allow.
    for (const data of [
      { signature: new Uint8Array(64).fill(0xab) },
      { previousHash: "f".repeat(64) },
      { signingKeyRef: "kms://local-dev/keys/attacker" },
    ]) {
      await expect(
        prisma.medicalRecord.update({ where: { id: record.id }, data }),
      ).rejects.toThrow(/write-once/i);
    }

    for (const data of [{ recordHash: "e".repeat(64) }, { chainSeq: 999 }, { keyVersion: 2 }]) {
      await expect(
        prisma.medicalRecord.update({ where: { id: record.id }, data }),
      ).rejects.toThrow(/append-only/i);
    }
  });
});

describe("getRecord: decryption is gated by ABAC", () => {
  let recordId: string;

  beforeAll(async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });
    recordId = record.id;
  });

  it("allows the treating doctor under TREATMENT, with a policy and reason", async () => {
    const result = await getRecord({ actor: doctor, recordId, purpose: "TREATMENT" });

    expect(result.allowed).toBe(true);
    if (!result.allowed) return;

    expect(result.authz.decision).toBe("ALLOW");
    expect(result.authz.policy).toBe("treatment-relationship");
    expect(result.authz.reason).toMatch(/TREATING_PHYSICIAN/);
    expect(result.event.decision).toBe("ALLOW");
    expect(result.payload).toEqual(V1_PAYLOAD);
  });

  it("denies the same doctor under RESEARCH -- only the purpose changed", async () => {
    const result = await getRecord({ actor: doctor, recordId, purpose: "RESEARCH" });

    expect(result.allowed).toBe(false);
    expect(result.authz.decision).toBe("DENY");
    expect(result.authz.reason).toMatch(/TREATMENT/);
    expect(result).not.toHaveProperty("payload");
  });

  it("denies a clinician with no care relationship", async () => {
    const result = await getRecord({ actor: labTech, recordId, purpose: "TREATMENT" });

    expect(result.allowed).toBe(false);
    expect(result.authz.decision).toBe("DENY");
    expect(result).not.toHaveProperty("payload");
  });

  it("allows the patient under PATIENT_ACCESS", async () => {
    const result = await getRecord({
      actor: patientUser,
      recordId,
      purpose: "PATIENT_ACCESS",
    });

    expect(result.allowed).toBe(true);
    if (!result.allowed) return;
    expect(result.authz.policy).toBe("patient-self-access");
  });

  it("denies the patient under TREATMENT", async () => {
    const result = await getRecord({
      actor: patientUser,
      recordId,
      purpose: "TREATMENT",
    });

    expect(result.allowed).toBe(false);
  });

  it("emits an audit-ready decision on both allow and deny", async () => {
    const allowed = await getRecord({ actor: doctor, recordId, purpose: "TREATMENT" });
    const denied = await getRecord({ actor: labTech, recordId, purpose: "TREATMENT" });

    for (const result of [allowed, denied]) {
      expect(Object.keys(result.event).sort()).toEqual([
        "action",
        "actorId",
        "actorRole",
        "decision",
        "occurredAt",
        "patientId",
        "policy",
        "purpose",
        "reason",
        "resourceId",
        "resourceType",
      ]);
    }

    expect(allowed.event.decision).toBe("ALLOW");
    expect(denied.event.decision).toBe("DENY");
    expect(denied.event.actorRole).toBe(Role.LAB_TECH);
  });

  it("returns the same flat denial for a record that does not exist", async () => {
    const missing = await getRecord({
      actor: doctor,
      recordId: "00000000-0000-4000-8000-000000000000",
      purpose: "TREATMENT",
    });

    expect(missing.allowed).toBe(false);
    expect(missing).not.toHaveProperty("record");
  });
});

describe("getRecord: a row that fails its signature is refused before decryption", () => {
  /** Every RECORD_READ event for one record, oldest first. */
  async function readEventsFor(recordId: string) {
    return prisma.auditEvent.findMany({
      where: { action: "RECORD_READ", targetId: recordId },
      select: { result: true, reason: true },
      orderBy: { seq: "asc" },
    });
  }

  /** What a genuine decryption failure looks like to a caller. */
  const DECRYPTION_FAILURE = new DecryptionError();

  async function expectRefusedAsDecryptionFailure(recordId: string) {
    const before = await readEventsFor(recordId);

    let returned: unknown = undefined;
    let thrown: unknown = undefined;
    try {
      returned = await getRecord({ actor: doctor, recordId, purpose: "TREATMENT" });
    } catch (error) {
      thrown = error;
    }

    // Nothing returned at all, so no payload and no metadata.
    expect(returned).toBeUndefined();
    // The same bare error, name and message as a failed decryption. Nothing
    // says "signature" or names the record.
    expect(thrown).toBeInstanceOf(DecryptionError);
    expect((thrown as Error).name).toBe(DECRYPTION_FAILURE.name);
    expect((thrown as Error).message).toBe(DECRYPTION_FAILURE.message);
    expect(String((thrown as Error).message)).not.toMatch(/signature|hash|integrity/i);
    expect(String((thrown as Error).message)).not.toContain(recordId);

    // Exactly one new event: FAILURE, with the integrity reason. No ALLOW.
    const after = await readEventsFor(recordId);
    expect(after.slice(before.length)).toEqual([
      {
        result: "FAILURE",
        reason: "Stored record failed its integrity check; not disclosed.",
      },
    ]);
  }

  it("refuses a record whose signature bytes were tampered (trigger disabled)", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    // Sanity: the untampered row reads.
    const clean = await getRecord({ actor: doctor, recordId: record.id, purpose: "TREATMENT" });
    expect(clean.allowed).toBe(true);

    // Owner-level attacker, as in demo:tamper: trigger off, flip one bit of
    // the signature, trigger back on. contentHash and recordHash are untouched,
    // so only the signature check can catch this.
    await asTableOwner(async (tx) => {
      await tx.$executeRaw`
        UPDATE medical_records
        SET signature = set_byte(signature, 0, get_byte(signature, 0) # 1)
        WHERE id = ${record.id}::uuid
      `;
    });
    expect(Object.values(await triggerStates()).every((state) => state === "O")).toBe(true);
    expect(await verifyStoredContentHash(record.id)).toBe(true);

    await expectRefusedAsDecryptionFailure(record.id);
  });

  it("refuses a relabelled record whose contentHash AND stored recordHash were recomputed", async () => {
    const record = await createRecord({
      actor: doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: V1_PAYLOAD,
    });

    // recordType is outside contentHash but inside the signed record hash.
    // The attacker relabels it and rewrites the stored recordHash to match,
    // so checks 1 and 2 pass and the signature is the only thing left.
    const row = await prisma.medicalRecord.findUniqueOrThrow({ where: { id: record.id } });
    const forgedRecordHash = computeRecordHashHex({
      recordId: row.id,
      patientId: row.patientId,
      organizationId: row.organizationId,
      doctorId: row.doctorId,
      createdBy: row.createdBy,
      recordType: "LAB_RESULT",
      version: row.version,
      previousVersionId: row.previousVersionId,
      encryptedPayload: row.encryptedPayload,
      wrappedDek: row.wrappedDek,
      iv: row.iv,
      authTag: row.authTag,
      previousHash: row.previousHash,
      timestamp: row.timestamp,
      signingKeyRef: row.signingKeyRef,
      keyVersion: row.keyVersion,
    });
    await asTableOwner(async (tx) => {
      await tx.$executeRaw`
        UPDATE medical_records
        SET "recordType" = 'LAB_RESULT', "recordHash" = ${forgedRecordHash}
        WHERE id = ${record.id}::uuid
      `;
    });
    expect(await verifyStoredContentHash(record.id)).toBe(true);

    await expectRefusedAsDecryptionFailure(record.id);
  });
});
