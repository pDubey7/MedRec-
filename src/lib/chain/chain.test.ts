import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { prisma } from "@/lib/db";
import { amendRecord, createRecord, type RecordMetadata } from "@/lib/records";
import { asTableOwner, triggerStates } from "@/test-support/attacker";
import {
  createChainFixture,
  truncateRecordTables,
  type ChainFixture,
} from "@/test-support/chain-fixtures";

import {
  CHAIN_RECORD_SELECT,
  computeRecordHashHex,
  GENESIS_HASH,
  recordHashPreimage,
  signChainHead,
  verifyChain,
  verifyRecordSignature,
  verifyStoredRecordSignature,
} from "./index";
import { lockChainHead } from "./head";

/**
 * Tamper-evidence, against the REAL dev Postgres on :5435. No mocks: the
 * concurrency tests below rely on actual row locks, the unique indexes and
 * the triggers.
 *
 * Every test starts from empty record tables and the suite TRUNCATEs on exit,
 * so the dev database is left clean.
 */

let fixture: ChainFixture;
let other: ChainFixture;

beforeAll(async () => {
  await truncateRecordTables();
  fixture = await createChainFixture("chain");
  other = await createChainFixture("chain-other");
});

beforeEach(async () => {
  await truncateRecordTables();
});

afterAll(async () => {
  await fixture.teardown();
  await other.teardown();
  await prisma.$disconnect();
});

async function create(
  f: ChainFixture = fixture,
  notes = "Routine review.",
): Promise<RecordMetadata> {
  return createRecord({
    actor: f.doctor,
    patientId: f.patientId,
    recordType: "CONSULTATION_NOTE",
    payload: { notes },
  });
}

async function createChain(n: number, f: ChainFixture = fixture) {
  const records: RecordMetadata[] = [];
  for (let i = 0; i < n; i++) records.push(await create(f, `Note ${i + 1}`));
  return records;
}

async function loadRow(id: string) {
  return prisma.medicalRecord.findUniqueOrThrow({
    where: { id },
    select: CHAIN_RECORD_SELECT,
  });
}

// ---------------------------------------------------------------------------

describe("record hash", () => {
  it("is a canonical object over the specified fields plus provenance, not a joined string", async () => {
    const [record] = await createChain(1);
    const row = await loadRow(record!.id);

    const preimage = recordHashPreimage({
      recordId: row.id,
      patientId: row.patientId,
      organizationId: row.organizationId,
      doctorId: row.doctorId,
      createdBy: row.createdBy,
      recordType: row.recordType,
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

    for (const field of [
      "recordId",
      "patientId",
      "organizationId",
      "version",
      "encryptedPayloadHash",
      "previousHash",
      "timestamp",
    ]) {
      expect(preimage).toHaveProperty(field);
    }
    expect(computeRecordHashHex({ ...row, recordId: row.id })).toBe(row.recordHash);
  });
});

describe("clean chain", () => {
  it("links every record to its predecessor's signed recordHash, from genesis", async () => {
    const records = await createChain(4);

    expect(records.map((r) => r.chainSeq)).toEqual([1, 2, 3, 4]);
    expect(records[0]!.previousHash).toBe(GENESIS_HASH);
    for (let i = 1; i < records.length; i++) {
      expect(records[i]!.previousHash).toBe(records[i - 1]!.recordHash);
      // The link is the signed record hash, NOT the payload-only contentHash.
      expect(records[i]!.previousHash).not.toBe(records[i - 1]!.contentHash);
    }

    const head = await prisma.chainHead.findUniqueOrThrow({
      where: { organizationId: fixture.organizationId },
    });
    expect(head.count).toBe(4);
    expect(head.headHash).toBe(records[3]!.recordHash);
  });

  it("verifies end to end: every hash, link, signature and the anchor", async () => {
    const records = await createChain(3);
    // An amendment joins the same org chain.
    const amended = await amendRecord({
      actor: fixture.doctor,
      recordId: records[1]!.id,
      payload: { notes: "Amended." },
    });
    expect(amended.chainSeq).toBe(4);

    const anchor = await signChainHead(fixture.organizationId);
    expect(anchor.count).toBe(4);
    expect(anchor.headHash).toBe(amended.recordHash);

    const report = await verifyChain(fixture.organizationId);

    expect(report.valid).toBe(true);
    expect(report.length).toBe(4);
    expect(report.firstBrokenLink).toBeNull();
    expect(report.records.every((r) => r.failures.length === 0)).toBe(true);
    expect(report.recomputedHeadHash).toBe(amended.recordHash);
    expect(report.storedHeadMatches).toBe(true);
    expect(report.anchor.status).toBe("VALID");
    expect(report.anchor.signatureValid).toBe(true);

    for (const record of [...records, amended]) {
      expect(await verifyRecordSignature(await loadRow(record.id))).toBe(true);
    }
  });

  it("accepts records appended after the latest anchor", async () => {
    await createChain(2);
    await signChainHead(fixture.organizationId);
    await createChain(2);

    const report = await verifyChain(fixture.organizationId);
    expect(report.valid).toBe(true);
    expect(report.anchor).toMatchObject({ status: "VALID", count: 2 });
    expect(report.length).toBe(4);
  });

  it("keeps organisations on independent chains", async () => {
    const a1 = await create(fixture);
    const b1 = await create(other);
    const a2 = await create(fixture);

    expect(b1.chainSeq).toBe(1);
    expect(b1.previousHash).toBe(GENESIS_HASH);
    expect(a2.previousHash).toBe(a1.recordHash);

    expect((await verifyChain(fixture.organizationId)).valid).toBe(true);
    expect((await verifyChain(other.organizationId)).valid).toBe(true);
  });

  it("verifies an empty chain with no anchor as trivially valid", async () => {
    const report = await verifyChain(fixture.organizationId);
    expect(report).toMatchObject({
      valid: true,
      length: 0,
      recomputedHeadHash: GENESIS_HASH,
      anchor: { status: "NONE" },
    });
  });
});

describe("unsigned is not a state a record can be in", () => {
  it("is refused by the database even on a raw INSERT", async () => {
    const [record] = await createChain(1);

    // Copy a valid row but omit the attestation columns.
    await expect(
      prisma.$executeRawUnsafe(
        `INSERT INTO medical_records
           (id, "patientId", "organizationId", "doctorId", version, "recordType",
            "encryptedPayload", "wrappedDek", iv, "authTag", "contentHash",
            "createdBy", "chainSeq", "recordHash", "keyVersion", "previousHash", "signingKeyRef")
         SELECT gen_random_uuid(), "patientId", "organizationId", "doctorId", version, "recordType",
            "encryptedPayload", "wrappedDek", iv, "authTag", "contentHash",
            "createdBy", 99, "recordHash", "keyVersion", "previousHash" || '', "signingKeyRef"
         FROM medical_records WHERE id = $1::uuid`,
        record!.id,
      ),
    ).rejects.toThrow(/signature|not-null|null value/i);
  });

  it("refuses an empty signature even with the append-only trigger disabled (CHECK constraint)", async () => {
    const [record] = await createChain(1);

    await expect(
      asTableOwner(async (tx) => {
        await tx.$executeRawUnsafe(
          `UPDATE medical_records SET signature = ''::bytea WHERE id = $1::uuid`,
          record!.id,
        );
      }),
    ).rejects.toThrow(/medical_records_signature_ed25519|check constraint/i);

    expect((await triggerStates()).medical_records_append_only_trigger).toBe("O");
  });

  it("verifyRecordSignature treats a missing signature as INVALID, never as unsigned", async () => {
    const [record] = await createChain(1);
    const row = await loadRow(record!.id);

    expect(await verifyRecordSignature({ ...row, signature: new Uint8Array(0) })).toBe(false);
    expect(await verifyRecordSignature(row)).toBe(true);
  });
});

describe("tampering with a middle record directly in SQL", () => {
  it("names record 2 as the first broken link, fails its signature, and breaks the anchor", async () => {
    const [r1, r2, r3] = await createChain(3);
    await signChainHead(fixture.organizationId);

    // Backdate record 2 by a day: the classic "this prescription was written
    // before the incident" edit.
    await asTableOwner(async (tx) => {
      await tx.$executeRawUnsafe(
        `UPDATE medical_records SET "timestamp" = "timestamp" - interval '1 day' WHERE id = $1::uuid`,
        r2!.id,
      );
    });
    expect((await triggerStates()).medical_records_append_only_trigger).toBe("O");

    const report = await verifyChain(fixture.organizationId);

    expect(report.valid).toBe(false);

    // The first broken link is exactly record 2.
    expect(report.firstBrokenLink).toMatchObject({
      position: 2,
      chainSeq: 2,
      recordId: r2!.id,
    });
    expect(report.firstBrokenLink!.failures).toEqual(
      expect.arrayContaining(["RECORD_HASH_MISMATCH", "SIGNATURE_INVALID"]),
    );
    expect(report.firstBrokenLink!.failures).not.toContain("BROKEN_LINK");

    // Record 1 is clean; record 3 is intact but its link to 2 no longer holds.
    expect(report.records[0]!.failures).toEqual([]);
    expect(report.records[2]).toEqual({
      chainSeq: 3,
      recordId: r3!.id,
      failures: ["BROKEN_LINK"],
    });

    // Per-record signatures: only record 2 fails.
    expect(await verifyRecordSignature(await loadRow(r1!.id))).toBe(true);
    expect(await verifyRecordSignature(await loadRow(r2!.id))).toBe(false);
    expect(await verifyRecordSignature(await loadRow(r3!.id))).toBe(true);

    // The anchor no longer matches the recomputed chain.
    expect(report.anchor.status).toBe("HEAD_MISMATCH");
    expect(report.anchor.signatureValid).toBe(true);
    expect(report.anchor.recomputedHeadHashAtCount).not.toBe(report.anchor.anchoredHeadHash);
  });

  it("detects an attacker who recomputes the whole chain: links pass, signatures and anchor do not", async () => {
    const [, r2, r3] = await createChain(3);
    const anchor = await signChainHead(fixture.organizationId);

    // Rewrite record 2, then recompute every hash after it so that the
    // unsigned chain is internally consistent again, and fix up the head.
    await asTableOwner(async (tx) => {
      await tx.$executeRawUnsafe(
        `UPDATE medical_records SET "timestamp" = "timestamp" - interval '1 day' WHERE id = $1::uuid`,
        r2!.id,
      );
      const row2 = await tx.medicalRecord.findUniqueOrThrow({ where: { id: r2!.id }, select: CHAIN_RECORD_SELECT });
      const h2 = computeRecordHashHex({ ...row2, recordId: row2.id });
      await tx.$executeRawUnsafe(`UPDATE medical_records SET "recordHash" = $1 WHERE id = $2::uuid`, h2, r2!.id);

      // Record 3 has to be rewritten too, or the unique (org, previousHash)
      // index and the link check would expose the edit.
      await tx.$executeRawUnsafe(`UPDATE medical_records SET "previousHash" = $1 WHERE id = $2::uuid`, h2, r3!.id);
      const row3 = await tx.medicalRecord.findUniqueOrThrow({ where: { id: r3!.id }, select: CHAIN_RECORD_SELECT });
      const h3 = computeRecordHashHex({ ...row3, recordId: row3.id });
      await tx.$executeRawUnsafe(`UPDATE medical_records SET "recordHash" = $1 WHERE id = $2::uuid`, h3, r3!.id);

      await tx.$executeRawUnsafe(
        `UPDATE chain_heads SET "headHash" = $1 WHERE "organizationId" = $2::uuid`,
        h3,
        fixture.organizationId,
      );
    });

    const report = await verifyChain(fixture.organizationId);

    // The pure hash chain is consistent again...
    for (const check of report.records) {
      expect(check.failures).not.toContain("BROKEN_LINK");
      expect(check.failures).not.toContain("RECORD_HASH_MISMATCH");
    }
    expect(report.storedHeadMatches).toBe(true);

    // ...but the attacker could not re-sign anything.
    expect(report.valid).toBe(false);
    expect(report.firstBrokenLink).toMatchObject({ chainSeq: 2, failures: ["SIGNATURE_INVALID"] });
    expect(report.records[2]!.failures).toEqual(["SIGNATURE_INVALID"]);
    expect(report.anchor.status).toBe("HEAD_MISMATCH");
    expect(report.anchor.anchoredHeadHash).toBe(anchor.headHash);
  });

  it("detects tail truncation through the anchor even though every remaining record is valid", async () => {
    const [, , r3] = await createChain(3);
    await signChainHead(fixture.organizationId);

    const r2 = (await prisma.medicalRecord.findFirstOrThrow({
      where: { organizationId: fixture.organizationId, chainSeq: 2 },
    }));

    await asTableOwner(async (tx) => {
      await tx.$executeRawUnsafe(`DELETE FROM medical_records WHERE id = $1::uuid`, r3!.id);
      // chain_heads trigger is off too, so the head can be rewound.
      await tx.$executeRawUnsafe(
        `UPDATE chain_heads SET "headHash" = $1, count = 2 WHERE "organizationId" = $2::uuid`,
        r2.recordHash,
        fixture.organizationId,
      );
    });

    const report = await verifyChain(fixture.organizationId);
    expect(report.firstBrokenLink).toBeNull();
    expect(report.storedHeadMatches).toBe(true);
    expect(report.anchor.status).toBe("COUNT_EXCEEDS_CHAIN");
    expect(report.valid).toBe(false);
  });
});

describe("signature swap (invariant 10)", () => {
  it("is refused by the write-once trigger, through Prisma and raw SQL", async () => {
    const [r1, r2] = await createChain(2);
    const row1 = await loadRow(r1!.id);

    await expect(
      prisma.medicalRecord.update({
        where: { id: r2!.id },
        data: { signature: new Uint8Array(row1.signature) },
      }),
    ).rejects.toThrow(/signature is write-once/i);

    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE medical_records SET signature = (SELECT signature FROM medical_records WHERE id = $1::uuid) WHERE id = $2::uuid`,
        r1!.id,
        r2!.id,
      ),
    ).rejects.toThrow(/write-once/i);

    // Untouched.
    expect(await verifyRecordSignature(await loadRow(r2!.id))).toBe(true);
    expect((await verifyChain(fixture.organizationId)).valid).toBe(true);
  });

  it("is still caught by the verifier if an owner bypasses the trigger", async () => {
    const [r1, r2] = await createChain(2);

    await asTableOwner(async (tx) => {
      await tx.$executeRawUnsafe(
        `UPDATE medical_records SET signature = (SELECT signature FROM medical_records WHERE id = $1::uuid) WHERE id = $2::uuid`,
        r1!.id,
        r2!.id,
      );
    });

    expect(await verifyRecordSignature(await loadRow(r2!.id))).toBe(false);
    const report = await verifyChain(fixture.organizationId);
    expect(report.firstBrokenLink).toMatchObject({ chainSeq: 2, failures: ["SIGNATURE_INVALID"] });
  });

  it("rejects a record re-labelled with another org's key", async () => {
    const [r1] = await createChain(1);
    const foreign = await prisma.organization.findUniqueOrThrow({
      where: { id: other.organizationId },
      select: { publicKeyRef: true },
    });
    const row = await loadRow(r1!.id);

    expect(
      await verifyRecordSignature({ ...row, signingKeyRef: foreign.publicKeyRef! }),
    ).toBe(false);
  });

  it("signed anchors are strictly append-only", async () => {
    await createChain(1);
    const anchor = await signChainHead(fixture.organizationId);

    await expect(
      prisma.signedAnchor.update({ where: { id: anchor.id }, data: { count: 99 } }),
    ).rejects.toThrow(/append-only/i);
    await expect(
      prisma.signedAnchor.delete({ where: { id: anchor.id } }),
    ).rejects.toThrow(/append-only/i);
  });

  it("the chain head only moves forward by one", async () => {
    await createChain(2);
    await expect(
      prisma.chainHead.update({
        where: { organizationId: fixture.organizationId },
        data: { count: 1 },
      }),
    ).rejects.toThrow(/forward-only/i);
    await expect(
      prisma.chainHead.delete({ where: { organizationId: fixture.organizationId } }),
    ).rejects.toThrow(/forward-only/i);
  });
});

describe("verifyStoredRecordSignature", () => {
  it("returns found:false for an unknown id and a bare boolean otherwise", async () => {
    const [r1] = await createChain(1);
    expect(await verifyStoredRecordSignature("00000000-0000-4000-8000-000000000000")).toEqual({ found: false });
    expect(await verifyStoredRecordSignature(r1!.id)).toEqual({ found: true, valid: true });
  });
});

// ---------------------------------------------------------------------------
// Concurrency: LIVE Postgres, real row locks, no mocks.
// ---------------------------------------------------------------------------

async function assertLinearChain(expected: number) {
  const rows = await prisma.medicalRecord.findMany({
    where: { organizationId: fixture.organizationId },
    select: { id: true, chainSeq: true, previousHash: true, recordHash: true },
    orderBy: { chainSeq: "asc" },
  });

  expect(rows).toHaveLength(expected);
  // Positions 1..N, no gaps, no duplicates.
  expect(rows.map((r) => r.chainSeq)).toEqual(Array.from({ length: expected }, (_, i) => i + 1));
  // Exactly one record hangs off genesis.
  expect(rows.filter((r) => r.previousHash === GENESIS_HASH)).toHaveLength(1);
  // Every predecessor is claimed by exactly one successor: no fork.
  expect(new Set(rows.map((r) => r.previousHash)).size).toBe(expected);
  for (let i = 1; i < rows.length; i++) {
    expect(rows[i]!.previousHash).toBe(rows[i - 1]!.recordHash);
  }

  // The head advanced exactly once per record, to the last record.
  const head = await prisma.chainHead.findUniqueOrThrow({
    where: { organizationId: fixture.organizationId },
  });
  expect(head.count).toBe(expected);
  expect(head.headHash).toBe(rows.at(-1)!.recordHash);

  const report = await verifyChain(fixture.organizationId);
  expect(report.valid).toBe(true);
  expect(report.firstBrokenLink).toBeNull();
  return rows;
}

describe("concurrency (live Postgres on :5435)", () => {
  it("serialises appends on the chain-head row lock", async () => {
    await createChain(1);

    let lockHeld!: () => void;
    const lockAcquired = new Promise<void>((resolve) => (lockHeld = resolve));
    let releaseLock!: () => void;
    const gate = new Promise<void>((resolve) => (releaseLock = resolve));

    // A transaction that takes the head lock and sits on it.
    const holder = prisma.$transaction(
      async (tx) => {
        await lockChainHead(tx, fixture.organizationId);
        lockHeld();
        await gate;
      },
      { timeout: 20_000 },
    );
    await lockAcquired;

    let finished = false;
    const pending = create(fixture, "Blocked append").then((record) => {
      finished = true;
      return record;
    });

    await new Promise((resolve) => setTimeout(resolve, 750));
    expect(finished).toBe(false);

    // Postgres itself reports a session waiting on a row lock.
    const [waiting] = await prisma.$queryRaw<{ n: number }[]>`
      SELECT count(*)::int AS n FROM pg_locks WHERE NOT granted
    `;
    expect(waiting!.n).toBeGreaterThan(0);

    releaseLock();
    await holder;
    const record = await pending;

    expect(record.chainSeq).toBe(2);
    await assertLinearChain(2);
  });

  it.each([2, 10])(
    "%i concurrent createRecord calls on one org: one predecessor each, no fork, no deadlock",
    async (n) => {
      const started = Date.now();
      const results = await Promise.allSettled(
        Array.from({ length: n }, (_, i) => create(fixture, `Concurrent ${i}`)),
      );
      const elapsed = Date.now() - started;

      const rejected = results.filter((r) => r.status === "rejected");
      expect(rejected).toEqual([]);

      const rows = await assertLinearChain(n);
      const ids = new Set(
        results.map((r) => (r as PromiseFulfilledResult<RecordMetadata>).value.id),
      );
      expect(new Set(rows.map((r) => r.id))).toEqual(ids);

      console.info(
        `[concurrency] ${n} concurrent appends on live Postgres: ${n} committed, ` +
          `seq 1..${n}, head.count=${n}, chain valid, ${elapsed}ms`,
      );
    },
    30_000,
  );

  it("10 concurrent appends interleaved with anchor signing and another org stay consistent", async () => {
    const work = [
      ...Array.from({ length: 10 }, (_, i) => create(fixture, `Mixed ${i}`)),
      ...Array.from({ length: 5 }, (_, i) => create(other, `Other ${i}`)),
      signChainHead(fixture.organizationId),
      signChainHead(fixture.organizationId),
    ];
    const results = await Promise.allSettled(work);
    expect(results.filter((r) => r.status === "rejected")).toEqual([]);

    await assertLinearChain(10);

    const otherReport = await verifyChain(other.organizationId);
    expect(otherReport).toMatchObject({ valid: true, length: 5 });

    // Every anchor signed mid-flight matches the chain prefix it captured.
    const anchors = await prisma.signedAnchor.findMany({
      where: { organizationId: fixture.organizationId },
    });
    expect(anchors).toHaveLength(2);
    const rows = await prisma.medicalRecord.findMany({
      where: { organizationId: fixture.organizationId },
      orderBy: { chainSeq: "asc" },
      select: { recordHash: true },
    });
    for (const anchor of anchors) {
      const expected = anchor.count === 0 ? GENESIS_HASH : rows[anchor.count - 1]!.recordHash;
      expect(anchor.headHash).toBe(expected);
    }
  }, 30_000);
});
