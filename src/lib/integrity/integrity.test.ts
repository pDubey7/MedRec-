import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import type { Prisma } from "@/generated/prisma/client";
import { AuditWriteError, signAuditHead, verifyAuditChain } from "@/lib/audit";
import { lockAuditHead } from "@/lib/audit/append";
import {
  CHAIN_RECORD_SELECT,
  computeRecordHashHex,
  signChainHead,
  verifyChain,
  type ChainRecordRow,
} from "@/lib/chain";
import { lockChainHead } from "@/lib/chain/head";
import { getKms, setKms, type KmsProvider } from "@/lib/crypto";
import { prisma } from "@/lib/db";
import {
  getInclusionProof,
  leafFromHex,
  lockMerkleHead,
  merkleRoot,
  sealMerkleBatch,
  verifyInclusion,
} from "@/lib/merkle";
import { createRecord, getRecord, type ClinicalPayload } from "@/lib/records";
import {
  asMerkleTableOwner,
  asTableOwner,
  dumpAuditTables,
  dumpMerkleTables,
  triggerStates,
  withAuditWritesFailing,
} from "@/test-support/attacker";
import {
  createChainFixture,
  truncateAuditTables,
  truncateRecordTables,
  type ChainFixture,
} from "@/test-support/chain-fixtures";

import {
  IntegrityService,
  NoopExternalAnchor,
  runIntegrityJob,
  verifyEverything,
  type IntegrityReport,
} from "./index";

/**
 * Merkle batching, unified verification and the integrity job, against the
 * REAL dev Postgres on :5435. No mocks: locks, unique indexes, CHECKs and
 * triggers are the real ones. Tamper tests disable triggers inside one
 * transaction, as demo:tamper does (test-support/attacker.ts).
 */

let fixture: ChainFixture;
let org: string;

const PHI = {
  diagnosis: "Merkle-PHI-Glomerulo-4471 suspected",
  medication: "phi-merkle-azathioprine-5520",
  notes: "PHI-MERKLE-NOTE family history disclosed in confidence",
};

const PAYLOAD: ClinicalPayload = {
  diagnosis: PHI.diagnosis,
  prescriptions: [{ medication: PHI.medication, doseMg: 50, frequency: "OD" }],
  notes: PHI.notes,
};

beforeAll(async () => {
  await truncateRecordTables();
  await truncateAuditTables();
  fixture = await createChainFixture("merkle");
  org = fixture.organizationId;
});

beforeEach(async () => {
  await truncateRecordTables();
  await truncateAuditTables();
});

afterAll(async () => {
  await fixture.teardown();
  await prisma.$disconnect();
});

function create(payload: ClinicalPayload = PAYLOAD) {
  return createRecord({
    actor: fixture.doctor,
    patientId: fixture.patientId,
    recordType: "DIAGNOSIS",
    payload,
  });
}

async function createN(n: number) {
  const out = [];
  for (let i = 0; i < n; i++) out.push(await create());
  return out;
}

async function rows(): Promise<ChainRecordRow[]> {
  return prisma.medicalRecord.findMany({
    where: { organizationId: org },
    select: CHAIN_RECORD_SELECT,
    orderBy: { chainSeq: "asc" },
  });
}

function hashOf(row: ChainRecordRow, over: Partial<ChainRecordRow> = {}): string {
  const r = { ...row, ...over };
  return computeRecordHashHex({
    recordId: r.id,
    patientId: r.patientId,
    organizationId: r.organizationId,
    doctorId: r.doctorId,
    createdBy: r.createdBy,
    recordType: r.recordType,
    version: r.version,
    previousVersionId: r.previousVersionId,
    encryptedPayload: r.encryptedPayload,
    wrappedDek: r.wrappedDek,
    iv: r.iv,
    authTag: r.authTag,
    previousHash: r.previousHash,
    timestamp: r.timestamp,
    signingKeyRef: r.signingKeyRef,
    keyVersion: r.keyVersion,
  });
}

async function batches() {
  return prisma.merkleBatch.findMany({ where: { organizationId: org }, orderBy: { batchSeq: "asc" } });
}

function codes(report: IntegrityReport) {
  return {
    records: report.components.records.failureCodes,
    audit: report.components.audit.failureCodes,
    merkle: report.components.merkle.failureCodes,
  };
}

/** Contiguous, gap-free, overlap-free, covering 1..sealedThrough. */
async function assertContiguousBatches(): Promise<number> {
  const all = await batches();
  let expectedFrom = 1;
  all.forEach((b, i) => {
    expect(b.batchSeq).toBe(i + 1);
    expect(b.fromChainSeq).toBe(expectedFrom);
    expect(b.toChainSeq).toBeGreaterThanOrEqual(b.fromChainSeq);
    expect(b.leafCount).toBe(b.toChainSeq - b.fromChainSeq + 1);
    expectedFrom = b.toChainSeq + 1;
  });
  const head = await prisma.merkleHead.findUnique({ where: { organizationId: org } });
  if (all.length > 0) expect(head).toMatchObject({ batchCount: all.length, sealedThrough: expectedFrom - 1 });
  return expectedFrom - 1;
}

// ---------------------------------------------------------------------------
describe("sealMerkleBatch", () => {
  it("is a no-op on an empty chain: no batch, no head, no audit event", async () => {
    expect(await sealMerkleBatch(org)).toEqual({ sealed: false, sealedThrough: 0, chainLength: 0 });
    expect(await prisma.merkleBatch.count()).toBe(0);
    expect(await prisma.auditEvent.count({ where: { organizationId: org } })).toBe(0);
  });

  it("seals everything unbatched, contiguously; a repeat is a no-op; PENDING_BATCH is visible", async () => {
    await createN(5);
    const first = await sealMerkleBatch(org);
    expect(first.sealed).toBe(true);
    if (!first.sealed) throw new Error("unreachable");
    expect(first.batch).toMatchObject({ batchSeq: 1, fromChainSeq: 1, toChainSeq: 5, leafCount: 5 });
    expect(first.batch.root).toBe(
      merkleRoot((await rows()).map((r) => leafFromHex(r.recordHash))).toString("hex"),
    );

    const events = await prisma.auditEvent.findMany({ where: { organizationId: org, action: "MERKLE_BATCH_SEAL" } });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      actorRole: "SYSTEM",
      actorUserId: null,
      targetType: "IntegrityReport",
      targetId: org,
      result: "SUCCESS",
    });

    const eventsBefore = await prisma.auditEvent.count({ where: { organizationId: org } });
    expect((await sealMerkleBatch(org)).sealed).toBe(false);
    expect(await prisma.auditEvent.count({ where: { organizationId: org } })).toBe(eventsBefore);

    await createN(3);
    const second = await sealMerkleBatch(org);
    expect(second.sealed && second.batch).toMatchObject({ batchSeq: 2, fromChainSeq: 6, toChainSeq: 8, leafCount: 3 });

    await createN(2);
    const report = await verifyEverything(org);
    expect(report.verdict).toBe("VALID");
    expect(report.failures).toEqual([]);
    expect(report.components.merkle).toMatchObject({
      verdict: "VALID",
      batchCount: 2,
      sealedThrough: 8,
      pending: { status: "PENDING_BATCH", count: 2, fromChainSeq: 9, toChainSeq: 10 },
      firstBroken: null,
    });
    expect(report.components.records).toMatchObject({ verdict: "VALID", length: 10 });
    expect(report.components.audit.verdict).toBe("VALID");
    await assertContiguousBatches();
  });

  it("IntegrityService exposes verifyEverything / sealMerkleBatch / runIntegrityJob", () => {
    expect(IntegrityService.verifyEverything).toBe(verifyEverything);
    expect(IntegrityService.sealMerkleBatch).toBe(sealMerkleBatch);
    expect(IntegrityService.runIntegrityJob).toBe(runIntegrityJob);
  });
});

// ---------------------------------------------------------------------------
describe("inclusion proofs (hashes only)", () => {
  it("every sealed record has a verifying proof; unsealed records are PENDING_BATCH", async () => {
    const records = await createN(7);
    await sealMerkleBatch(org);
    const pendingRecords = await createN(2);

    for (const record of records) {
      const result = await getInclusionProof(record.id);
      if (!result.found || result.proof.status !== "INCLUDED") throw new Error(`no proof for ${record.id}`);
      const { proof } = result;
      expect(proof.checks).toEqual({ proofReachesSignedRoot: true, batchSignatureValid: true, rangeComplete: true });
      expect(
        verifyInclusion({
          leaf: Buffer.from(proof.leaf, "hex"),
          index: proof.leafIndex,
          leafCount: proof.batch.leafCount,
          proof: proof.path.map((h) => Buffer.from(h, "hex")),
          root: Buffer.from(proof.batch.root, "hex"),
        }),
      ).toBe(true);
      // Hashes, positions and the requested id; nothing from the row.
      expect(Object.keys(proof).sort()).toEqual(["batch", "checks", "leaf", "leafIndex", "path", "recordId", "status"]);
      const json = JSON.stringify(proof);
      expect(json).not.toContain(fixture.patientId);
      expect(json).not.toContain(fixture.doctor.id);
      expect(json).not.toContain("DIAGNOSIS");
    }
    for (const record of pendingRecords) {
      const result = await getInclusionProof(record.id);
      expect(result.found && result.proof.status).toBe("PENDING_BATCH");
    }
    expect(await getInclusionProof(crypto.randomUUID())).toEqual({ found: false });
  });
});

// ---------------------------------------------------------------------------
describe("tamper detection (owner-level attacker, triggers disabled in-transaction)", () => {
  it("edit inside a batch, recordHash recomputed: Merkle root mismatch + chain link + signature, together", async () => {
    await createN(5);
    await sealMerkleBatch(org);
    const victim = (await rows())[1]!; // chainSeq 2
    const forged = hashOf(victim, { recordType: "LAB_RESULT" });

    await asTableOwner(async (tx) => {
      await tx.$executeRaw`
        UPDATE medical_records SET "recordType" = 'LAB_RESULT'::"RecordType", "recordHash" = ${forged}
        WHERE id = ${victim.id}::uuid`;
    });
    expect(Object.values(await triggerStates()).every((s) => s === "O")).toBe(true);

    const report = await verifyEverything(org);
    expect(report.verdict).toBe("INVALID");
    const c = codes(report);
    expect(c.merkle).toContain("MERKLE_ROOT_MISMATCH");
    expect(c.records).toEqual(expect.arrayContaining(["RECORD_BROKEN_LINK", "RECORD_SIGNATURE_INVALID"]));
    expect(report.components.records.firstBroken).toMatchObject({ kind: "RECORD", chainSeq: 2, failures: ["SIGNATURE_INVALID"] });
    expect(report.components.merkle.firstBroken).toMatchObject({ kind: "BATCH", batchSeq: 1, signatureValid: true });
    expect(report.guaranteesBroken).toEqual(expect.arrayContaining(["integrity", "authenticity"]));
    expect(report.failures).toContainEqual({ component: "merkle", code: "MERKLE_ROOT_MISMATCH", guarantee: "integrity" });
    expect(report.failures).toContainEqual({ component: "records", code: "RECORD_SIGNATURE_INVALID", guarantee: "authenticity" });

    // The proof endpoint sees it too.
    const proof = await getInclusionProof(victim.id);
    expect(proof.found && proof.proof.status).toBe("BATCH_DAMAGED");
  });

  it("edit inside a batch, recordHash left alone: Merkle leaf-hash mismatch + chain hash mismatch + signature", async () => {
    await createN(4);
    await sealMerkleBatch(org);
    const victim = (await rows())[2]!;
    await asTableOwner(async (tx) => {
      await tx.$executeRaw`
        UPDATE medical_records SET "recordType" = 'PRESCRIPTION'::"RecordType" WHERE id = ${victim.id}::uuid`;
    });
    const report = await verifyEverything(org);
    const c = codes(report);
    expect(c.merkle).toContain("MERKLE_LEAF_HASH_MISMATCH");
    expect(c.merkle).not.toContain("MERKLE_ROOT_MISMATCH");
    expect(report.components.merkle.firstBroken).toMatchObject({ leafHashMismatches: [3] });
    expect(c.records).toEqual(expect.arrayContaining(["RECORD_HASH_MISMATCH", "RECORD_SIGNATURE_INVALID"]));
  });

  it("recompute-the-whole-chain attack with NO chain anchor: caught by batch root, then by batch signature", async () => {
    await createN(6);
    await sealMerkleBatch(org);
    expect(await prisma.signedAnchor.count()).toBe(0);

    // Rewrite record 3 and re-link 3..6 so the hash chain is internally
    // consistent again, then move the stored head.
    const before = await rows();
    const rewritten: string[] = before.slice(0, 2).map((r) => r.recordHash);
    await asTableOwner(async (tx) => {
      let previous = before[1]!.recordHash;
      for (const row of before.slice(2)) {
        const over: Partial<ChainRecordRow> = { previousHash: previous };
        if (row.chainSeq === 3) over.recordType = "DISCHARGE_SUMMARY";
        const next = hashOf(row, over);
        await tx.$executeRaw`
          UPDATE medical_records
          SET "previousHash" = ${previous}, "recordHash" = ${next},
              "recordType" = ${over.recordType ?? row.recordType}::"RecordType"
          WHERE id = ${row.id}::uuid`;
        rewritten.push(next);
        previous = next;
      }
      await tx.$executeRaw`UPDATE chain_heads SET "headHash" = ${previous} WHERE "organizationId" = ${org}::uuid`;
    });

    const chain = await verifyChain(org);
    expect(chain.anchor.status).toBe("NONE");
    expect(chain.storedHeadMatches).toBe(true);
    // The hash walk alone is fooled: no link or hash failure anywhere.
    expect(chain.records.flatMap((r) => r.failures).filter((f) => f !== "SIGNATURE_INVALID")).toEqual([]);

    let report = await verifyEverything(org);
    expect(codes(report).merkle).toEqual(["MERKLE_ROOT_MISMATCH"]);
    expect(report.components.merkle.firstBroken).toMatchObject({ batchSeq: 1, signatureValid: true });

    // Attacker also rewrites the batch root to match the forged leaves.
    const forgedRoot = merkleRoot(rewritten.map(leafFromHex)).toString("hex");
    await asMerkleTableOwner(async (tx) => {
      await tx.$executeRaw`UPDATE merkle_batches SET root = ${forgedRoot} WHERE "organizationId" = ${org}::uuid`;
    });
    report = await verifyEverything(org);
    expect(codes(report).merkle).toEqual(["MERKLE_SIGNATURE_INVALID"]);
    expect(report.components.merkle.firstBroken).toMatchObject({ batchSeq: 1, signatureValid: false, recomputedRoot: forgedRoot });
    expect(report.failures).toContainEqual({ component: "merkle", code: "MERKLE_SIGNATURE_INVALID", guarantee: "authenticity" });
    expect(Object.values(await triggerStates()).every((s) => s === "O")).toBe(true);
  });

  it("deleting a record inside a sealed range: leafCount mismatch", async () => {
    await createN(5);
    await sealMerkleBatch(org);
    const victim = (await rows())[2]!;
    await asTableOwner(async (tx) => {
      await tx.$executeRaw`DELETE FROM medical_records WHERE id = ${victim.id}::uuid`;
    });
    const report = await verifyEverything(org);
    expect(codes(report).merkle).toEqual(expect.arrayContaining(["MERKLE_LEAF_COUNT_MISMATCH", "MERKLE_ROOT_MISMATCH"]));
    expect(report.components.merkle.firstBroken).toMatchObject({ batchSeq: 1, leafCount: 5, recordsPresent: 4 });
    expect(codes(report).records).toEqual(expect.arrayContaining(["RECORD_SEQUENCE_GAP", "RECORD_BROKEN_LINK"]));
  });

  it("deleting the NEWEST records of a sealed range: the chain alone passes, the batch does not", async () => {
    await createN(5);
    await sealMerkleBatch(org);
    const all = await rows();
    await asTableOwner(async (tx) => {
      await tx.$executeRaw`DELETE FROM medical_records WHERE id = ${all[4]!.id}::uuid`;
      await tx.$executeRaw`
        UPDATE chain_heads SET "headHash" = ${all[3]!.recordHash}, count = 4 WHERE "organizationId" = ${org}::uuid`;
    });
    expect((await verifyChain(org)).valid).toBe(true); // no chain anchor covers record 5
    const report = await verifyEverything(org);
    expect(report.components.records.verdict).toBe("VALID");
    expect(report.components.merkle.verdict).toBe("INVALID");
    expect(codes(report).merkle).toContain("MERKLE_LEAF_COUNT_MISMATCH");
    expect(report.verdict).toBe("INVALID");
  });

  it("deleting tail records AFTER the last batch: the open window, reported as expected", async () => {
    await createN(4);
    await sealMerkleBatch(org);
    await createN(3);
    const all = await rows();
    await asTableOwner(async (tx) => {
      await tx.$executeRaw`DELETE FROM medical_records WHERE id IN (${all[5]!.id}::uuid, ${all[6]!.id}::uuid)`;
      await tx.$executeRaw`
        UPDATE chain_heads SET "headHash" = ${all[4]!.recordHash}, count = 5 WHERE "organizationId" = ${org}::uuid`;
    });
    const report = await verifyEverything(org);
    // Undetectable without a later anchor or batch: this is the documented window.
    expect(report.verdict).toBe("VALID");
    expect(report.components.merkle.pending).toEqual({ status: "PENDING_BATCH", count: 1, fromChainSeq: 5, toChainSeq: 5 });
    expect(report.components.records.length).toBe(5);
  });
});

// ---------------------------------------------------------------------------
describe("append-only Merkle tables", () => {
  it("batch rows cannot be updated or deleted, by Prisma or raw SQL; heads are forward-only", async () => {
    await createN(2);
    const one = await sealMerkleBatch(org);
    await createN(2);
    const two = await sealMerkleBatch(org);
    if (!one.sealed || !two.sealed) throw new Error("unreachable");

    await expect(prisma.merkleBatch.update({ where: { id: one.batch.id }, data: { root: "0".repeat(64) } })).rejects.toThrow(/append-only/i);
    await expect(prisma.merkleBatch.delete({ where: { id: one.batch.id } })).rejects.toThrow(/append-only/i);
    await expect(prisma.$executeRawUnsafe(`UPDATE merkle_batches SET "leafCount" = "leafCount"`)).rejects.toThrow(/append-only/i);
    await expect(prisma.$executeRawUnsafe(`DELETE FROM merkle_batches`)).rejects.toThrow(/append-only/i);
    // Signature swap.
    await expect(
      prisma.$executeRaw`
        UPDATE merkle_batches SET signature = (SELECT signature FROM merkle_batches WHERE id = ${two.batch.id}::uuid)
        WHERE id = ${one.batch.id}::uuid`,
    ).rejects.toThrow(/append-only/i);

    await expect(prisma.merkleHead.update({ where: { organizationId: org }, data: { sealedThrough: 1 } })).rejects.toThrow(/forward-only/i);
    await expect(prisma.merkleHead.delete({ where: { organizationId: org } })).rejects.toThrow(/forward-only/i);
    await expect(
      prisma.merkleHead.update({ where: { organizationId: org }, data: { batchCount: 3, sealedThrough: 4 } }),
    ).rejects.toThrow(/forward-only/i);

    // Raw INSERTs that would gap, overlap or duplicate a range are refused.
    const insert = (seq: number, from: number, to: number) => prisma.$executeRaw`
      INSERT INTO merkle_batches (id, "organizationId", "batchSeq", "fromChainSeq", "toChainSeq", "leafCount",
        root, signature, "signingKeyRef", "keyVersion", "signedAt")
      SELECT gen_random_uuid(), "organizationId", ${seq}, ${from}, ${to}, ${to - from + 1},
        root, signature, "signingKeyRef", "keyVersion", now()
      FROM merkle_batches WHERE id = ${two.batch.id}::uuid`;
    await expect(insert(3, 7, 8)).rejects.toThrow(/must start at 5/);
    await expect(insert(3, 4, 6)).rejects.toThrow(/must start at 5|unique/i);
    await expect(insert(2, 3, 4)).rejects.toThrow(/unique/i);
    await expect(insert(9, 5, 6)).rejects.toThrow(/no predecessor/);
    await expect(insert(3, 5, 4)).rejects.toThrow(/check|range_ordered|leafCount/i);

    expect(await batches()).toHaveLength(2);
    expect((await verifyEverything(org)).verdict).toBe("VALID");
  });

  it("a batch signature swap (owner, trigger disabled) is caught", async () => {
    await createN(2);
    await sealMerkleBatch(org);
    await createN(2);
    await sealMerkleBatch(org);
    const [b1, b2] = await batches();
    await asMerkleTableOwner(async (tx) => {
      await tx.$executeRaw`UPDATE merkle_batches SET signature = ${b2!.signature} WHERE id = ${b1!.id}::uuid`;
      await tx.$executeRaw`UPDATE merkle_batches SET signature = ${b1!.signature} WHERE id = ${b2!.id}::uuid`;
    });
    const report = await verifyEverything(org);
    expect(report.components.merkle.firstBroken).toMatchObject({ batchSeq: 1, failures: ["SIGNATURE_INVALID"] });
    const checks = (await import("@/lib/merkle")).verifyMerkleBatches;
    expect((await checks(org)).batches.map((b) => b.failures)).toEqual([["SIGNATURE_INVALID"], ["SIGNATURE_INVALID"]]);
  });

  it("lib/merkle exports no update/delete function", async () => {
    const surface = Object.keys(await import("@/lib/merkle"));
    for (const name of surface) expect(name).not.toMatch(/update|delete|edit|remove|patch/i);
  });
});

// ---------------------------------------------------------------------------
describe("FAIL-CLOSED", () => {
  it("sealMerkleBatch commits nothing when its audit event cannot be written", async () => {
    await createN(3);
    const before = {
      batches: await prisma.merkleBatch.count(),
      heads: await prisma.merkleHead.count(),
      events: await prisma.auditEvent.count(),
    };
    await withAuditWritesFailing(async () => {
      await expect(sealMerkleBatch(org)).rejects.toBeInstanceOf(AuditWriteError);
    });
    expect({
      batches: await prisma.merkleBatch.count(),
      heads: await prisma.merkleHead.count(),
      events: await prisma.auditEvent.count(),
    }).toEqual(before);
    expect(before.batches).toBe(0);
    expect(before.heads).toBe(0); // not even the head row survives

    // Second seal attempt with a head row already present: still nothing.
    await sealMerkleBatch(org);
    await createN(1);
    const head = await prisma.merkleHead.findUniqueOrThrow({ where: { organizationId: org } });
    await withAuditWritesFailing(async () => {
      await expect(sealMerkleBatch(org)).rejects.toBeInstanceOf(AuditWriteError);
    });
    expect(await prisma.merkleHead.findUniqueOrThrow({ where: { organizationId: org } })).toEqual(head);
    expect(await prisma.merkleBatch.count()).toBe(1);
    expect((await sealMerkleBatch(org)).sealed).toBe(true); // works again afterwards
    await assertContiguousBatches();
  });

  it("the job reports FAILED for every step and commits nothing when audit is down", async () => {
    await createN(2);
    const result = await withAuditWritesFailing(() => runIntegrityJob({ organizationIds: [org] }));
    expect(result.ok).toBe(false);
    expect(result.organizations[0]).toMatchObject({
      chainAnchor: { status: "FAILED" },
      merkleBatch: { status: "FAILED" },
      auditAnchor: { status: "FAILED" },
    });
    expect(await prisma.signedAnchor.count()).toBe(0);
    expect(await prisma.merkleBatch.count()).toBe(0);
    expect(await prisma.auditAnchor.count()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
describe("PHI-free and decryption-free", () => {
  it("no clinical string in any new table, the report, the proofs or the job output", async () => {
    const records = await createN(4);
    const job = await runIntegrityJob({ organizationIds: [org] });
    await createN(1);
    const report = await verifyEverything(org);
    const proofs = await Promise.all(records.map((r) => getInclusionProof(r.id)));

    const haystack = [
      await dumpMerkleTables(),
      await dumpAuditTables(),
      JSON.stringify(report),
      JSON.stringify(proofs),
      JSON.stringify(job),
    ].join("\n");
    expect(haystack.length).toBeGreaterThan(1000);
    for (const value of Object.values(PHI)) expect(haystack).not.toContain(value);
    // The batch tables and the report carry no patient or clinician id either.
    const merkleAndReport = `${await dumpMerkleTables()}\n${JSON.stringify(report)}\n${JSON.stringify(proofs)}`;
    expect(merkleAndReport).not.toContain(fixture.patientId);
    expect(merkleAndReport).not.toContain(fixture.doctor.id);
  });

  it("verifyEverything and getInclusionProof use the KMS for public keys only", async () => {
    const [record] = await createN(3);
    await sealMerkleBatch(org);
    const real = getKms();
    const calls: string[] = [];
    const spy = new Proxy(real, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver);
        if (typeof value !== "function") return value;
        return (...args: unknown[]) => {
          calls.push(String(prop));
          return (value as (...a: unknown[]) => unknown).apply(target, args);
        };
      },
    }) as KmsProvider;
    setKms(spy);
    try {
      expect((await verifyEverything(org)).verdict).toBe("VALID");
      expect((await getInclusionProof(record!.id)).found).toBe(true);
    } finally {
      setKms(real);
    }
    expect(calls.length).toBeGreaterThan(0);
    expect(new Set(calls)).toEqual(new Set(["getPublicKey"]));
  });
});

// ---------------------------------------------------------------------------
describe("job:integrity", () => {
  it("signs, seals and anchors as SYSTEM; a second run writes nothing (idempotent)", async () => {
    await createN(3);
    const external = new NoopExternalAnchor();
    const first = await runIntegrityJob({ organizationIds: [org], externalAnchor: external });
    expect(first.ok).toBe(true);
    expect(first.organizations).toHaveLength(1);
    expect(first.organizations[0]).toMatchObject({
      chainAnchor: { status: "SIGNED", count: 3, published: true },
      merkleBatch: { status: "SEALED", count: 3, published: true },
      auditAnchor: { status: "SIGNED", published: true },
    });

    const snapshot = async () => ({
      anchors: await prisma.signedAnchor.count({ where: { organizationId: org } }),
      batches: await prisma.merkleBatch.count({ where: { organizationId: org } }),
      auditAnchors: await prisma.auditAnchor.count({ where: { organizationId: org } }),
      events: await prisma.auditEvent.count({ where: { organizationId: org } }),
    });
    const after1 = await snapshot();
    expect(after1).toMatchObject({ anchors: 1, batches: 1, auditAnchors: 1 });

    const second = await runIntegrityJob({ organizationIds: [org], externalAnchor: external });
    expect(second.organizations[0]).toEqual({
      organizationId: org,
      chainAnchor: { status: "UP_TO_DATE" },
      merkleBatch: { status: "UP_TO_DATE" },
      auditAnchor: { status: "UP_TO_DATE" },
    });
    expect(await snapshot()).toEqual(after1);

    // Only (hash, count) ever reached the external anchor.
    expect(external.published).toHaveLength(3);
    for (const p of external.published) expect(Object.keys(p).sort()).toEqual(["count", "hash"]);

    const systemEvents = await prisma.auditEvent.findMany({
      where: { organizationId: org, action: { in: ["RECORD_CHAIN_ANCHOR_SIGN", "MERKLE_BATCH_SEAL", "AUDIT_ANCHOR_SIGN"] } },
    });
    expect(systemEvents).toHaveLength(3);
    for (const e of systemEvents) expect(e).toMatchObject({ actorRole: "SYSTEM", actorUserId: null, result: "SUCCESS" });

    // The audit anchor covers everything except its own event.
    const auditAnchor = await prisma.auditAnchor.findFirstOrThrow({ where: { organizationId: org } });
    expect(auditAnchor.count).toBe(after1.events - 1);

    // New traffic: all three advance again.
    await createN(1);
    const third = await runIntegrityJob({ organizationIds: [org], externalAnchor: external });
    expect(third.organizations[0]).toMatchObject({
      chainAnchor: { status: "SIGNED", count: 4 },
      merkleBatch: { status: "SEALED", count: 1 },
      auditAnchor: { status: "SIGNED" },
    });
    expect((await verifyEverything(org)).verdict).toBe("VALID");
  });

  it("two concurrent job runs: one chain anchor, one batch, never two anchors over one head", async () => {
    await createN(4);
    const [a, b] = await Promise.all([
      runIntegrityJob({ organizationIds: [org] }),
      runIntegrityJob({ organizationIds: [org] }),
    ]);
    expect(a.ok && b.ok).toBe(true);
    expect(await prisma.signedAnchor.count({ where: { organizationId: org } })).toBe(1);
    expect(await prisma.merkleBatch.count({ where: { organizationId: org } })).toBe(1);
    const auditAnchors = await prisma.auditAnchor.findMany({ where: { organizationId: org } });
    expect(auditAnchors.length).toBeGreaterThanOrEqual(1);
    expect(new Set(auditAnchors.map((x) => x.count)).size).toBe(auditAnchors.length);
    expect((await verifyEverything(org)).verdict).toBe("VALID");
  });
});

// ---------------------------------------------------------------------------
// CONCURRENCY: live Postgres, real row locks, no mocks.
// ---------------------------------------------------------------------------
describe("concurrency (live Postgres on :5435)", () => {
  it(
    "createRecord + sealMerkleBatch + signChainHead + signAuditHead + reads + jobs on one org",
    async () => {
      const seed = await createN(4);
      const ops: Array<() => Promise<unknown>> = [];
      for (let i = 0; i < 24; i++) ops.push(() => create({ notes: `${PHI.notes} ${i}` }));
      for (let i = 0; i < 8; i++) ops.push(() => sealMerkleBatch(org));
      for (let i = 0; i < 3; i++) ops.push(() => signChainHead(org));
      for (let i = 0; i < 3; i++) ops.push(() => signAuditHead(org));
      for (let i = 0; i < 8; i++)
        ops.push(() => getRecord({ actor: fixture.doctor, recordId: seed[i % seed.length]!.id, purpose: "TREATMENT" }));
      for (let i = 0; i < 3; i++) ops.push(() => verifyEverything(org));
      for (let i = 0; i < 4; i++) ops.push(() => getInclusionProof(seed[i]!.id));
      for (let i = 0; i < 2; i++) ops.push(() => runIntegrityJob({ organizationIds: [org] }));
      // Interleave the kinds, and spread their start times over the run, so
      // seals and anchors land WHILE appends are committing, not before.
      ops.sort(() => Math.random() - 0.5);
      const delay = (i: number) => new Promise((r) => setTimeout(r, Math.floor((i / ops.length) * 1500)));

      const started = Date.now();
      const results = await Promise.allSettled(ops.map((op, i) => delay(i).then(op)));
      const elapsed = Date.now() - started;
      const rejected = results.filter((r) => r.status === "rejected");
      expect(rejected.map((r) => String((r as PromiseRejectedResult).reason))).toEqual([]);

      // Seals really overlapped the appends: several batches were cut while
      // records were still arriving.
      const sealedDuringRace = (await batches()).length;
      expect(sealedDuringRace).toBeGreaterThanOrEqual(3);

      // Close the window, then check everything.
      await sealMerkleBatch(org);
      const sealedThrough = await assertContiguousBatches();
      const recordCount = await prisma.medicalRecord.count({ where: { organizationId: org } });
      expect(recordCount).toBe(4 + 24);
      expect(sealedThrough).toBe(recordCount);

      const all = await batches();
      expect(all.reduce((n, b) => n + b.leafCount, 0)).toBe(recordCount);

      const report = await verifyEverything(org);
      expect(report.failures).toEqual([]);
      expect(report.verdict).toBe("VALID");
      expect(report.components.merkle.pending).toBeNull();
      expect(report.components.merkle.batchCount).toBe(all.length);
      expect((await verifyChain(org)).valid).toBe(true);
      expect((await verifyAuditChain(org)).valid).toBe(true);
      const sealEvents = await prisma.auditEvent.count({ where: { organizationId: org, action: "MERKLE_BATCH_SEAL" } });
      expect(sealEvents).toBe(all.length);

      console.info(
        `[merkle-concurrency] ${ops.length} concurrent ops (24 creates, 8 seals, 3+3 anchors, 8 reads, ` +
          `3 verifyEverything, 4 proofs, 2 jobs): no deadlock, ${sealedDuringRace} batches cut during the race, ` +
          `${all.length} contiguous batches ` +
          `[${all.map((b) => `${b.fromChainSeq}-${b.toChainSeq}`).join(", ")}] covering ${recordCount} records, ` +
          `record chain + audit chain + Merkle VALID, ${elapsed}ms`,
      );
    },
    120_000,
  );

  it("two concurrent seals: one batch plus a no-op, or two contiguous batches; never an overlap", async () => {
    const outcomes: string[] = [];
    for (let round = 0; round < 6; round++) {
      await createN(2);
      const racing: Array<Promise<unknown>> = [sealMerkleBatch(org), sealMerkleBatch(org)];
      // Odd rounds race a create between the two seals as well.
      if (round % 2 === 1) racing.splice(1, 0, create());
      const settled = await Promise.all(racing);
      const seals = settled.filter((s): s is Awaited<ReturnType<typeof sealMerkleBatch>> =>
        typeof s === "object" && s !== null && "sealed" in s,
      );
      const sealedCount = seals.filter((s) => s.sealed).length;
      if (round % 2 === 0) expect(sealedCount).toBe(1); // nothing new between them
      expect(sealedCount).toBeGreaterThanOrEqual(1);
      outcomes.push(seals.map((s) => (s.sealed ? `B${s.batch.fromChainSeq}-${s.batch.toChainSeq}` : "noop")).join("+"));
      await assertContiguousBatches();
    }
    expect((await verifyEverything(org)).components.merkle.verdict).toBe("VALID");
    console.info(`[merkle-concurrency] seal races: ${outcomes.join(" | ")}`);
  }, 60_000);

  it("lock order: record head (share) -> merkle head -> audit head; no deadlock against appends", async () => {
    await createN(2);
    const hold = (lock: (tx: Prisma.TransactionClient) => Promise<unknown>) => {
      let release!: () => void;
      let held!: () => void;
      const locked = new Promise<void>((r) => (held = r));
      const gate = new Promise<void>((r) => (release = r));
      const done = prisma.$transaction(
        async (tx) => {
          await lock(tx);
          held();
          await gate;
        },
        { timeout: 30_000 },
      );
      return { locked, release, done };
    };
    const tick = () => new Promise((r) => setTimeout(r, 400));

    // (a) Merkle head held: appends are unaffected; a seal waits.
    const merkle = hold((tx) => lockMerkleHead(tx, org));
    await merkle.locked;
    await create(); // completes while the merkle head is held
    let sealDone = false;
    const seal1 = sealMerkleBatch(org).then((r) => ((sealDone = true), r));
    await tick();
    expect(sealDone).toBe(false);
    merkle.release();
    await merkle.done;
    expect((await seal1).sealed).toBe(true);

    // (b) Record head held exclusively (an append in progress): a seal waits
    // for it; verification does not.
    const record = hold((tx) => lockChainHead(tx, org));
    await record.locked;
    sealDone = false;
    const pendingCreate = create();
    const seal2 = sealMerkleBatch(org).then((r) => ((sealDone = true), r));
    expect((await verifyEverything(org)).components.merkle.verdict).toBe("VALID");
    await tick();
    expect(sealDone).toBe(false);
    record.release();
    await record.done;
    await pendingCreate;
    await seal2;

    // (c) Audit head held: the seal gets the record head (share) and the
    // merkle head, then queues on the audit head; creates queue behind the
    // seal's share lock. Released, everything finishes.
    await createN(1);
    const audit = hold((tx) => lockAuditHead(tx, org));
    await audit.locked;
    const racing = [sealMerkleBatch(org), create(), create(), sealMerkleBatch(org), signChainHead(org)];
    await tick();
    const [waiting] = await prisma.$queryRaw<{ n: number }[]>`SELECT count(*)::int AS n FROM pg_locks WHERE NOT granted`;
    expect(waiting!.n).toBeGreaterThan(0);
    audit.release();
    await audit.done;
    const settled = await Promise.allSettled(racing);
    expect(settled.filter((s) => s.status === "rejected")).toEqual([]);

    await sealMerkleBatch(org);
    await assertContiguousBatches();
    expect((await verifyEverything(org)).verdict).toBe("VALID");
  }, 90_000);
});
