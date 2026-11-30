import { describe, expect, expectTypeOf, it } from "vitest";

import { evaluate, type AuthzContext } from "@/lib/authz";
import { sha256Hex } from "@/lib/crypto";
import { checkMerkleBatches, type MerkleBatchRow, type MerkleFailure } from "@/lib/merkle";
import type { AuditEventFailure } from "@/lib/audit";
import type { RecordFailure } from "@/lib/chain";

import {
  anchorDigest,
  ExternalAnchorInputError,
  FAILURE_CODE_GUARANTEES,
  merkleSection,
  NoopExternalAnchor,
  publishCheckpoint,
  type AnchorDigest,
  type ExternalAnchor,
  type ExternalAnchorReceipt,
} from "./index";

/** Pure tests: no database. */

const HASH = sha256Hex("a batch root");

describe("ExternalAnchor: only a hash and a count can be passed", () => {
  it("types: publish takes exactly (AnchorDigest, number)", () => {
    expectTypeOf<ExternalAnchor["publish"]>().parameters.toEqualTypeOf<[AnchorDigest, number]>();
    expectTypeOf<NoopExternalAnchor["publish"]>().parameters.toEqualTypeOf<[AnchorDigest, number]>();
    // A plain string is not an AnchorDigest.
    expectTypeOf<string>().not.toMatchTypeOf<AnchorDigest>();

    // Compile-time negatives, checked by `npm run typecheck` (tsc includes
    // test files). Each line below must be a type error; if one stops
    // being an error, tsc reports the unused directive.
    const anchor: ExternalAnchor = new NoopExternalAnchor();
    const record = { id: "r", patientId: "p", diagnosis: "x" };
    if (Math.random() > 2) {
      // @ts-expect-error a record object is not a hash
      void anchor.publish(record, 1);
      // @ts-expect-error an unbranded string is not an AnchorDigest
      void anchor.publish(HASH, 1);
      // @ts-expect-error a third argument does not exist
      void anchor.publish(anchorDigest(HASH), 1, record);
      // @ts-expect-error an object carrying extra fields is not accepted
      void anchor.publish({ hash: anchorDigest(HASH), count: 1, patientId: "p" });
      // @ts-expect-error the count is a number, not data
      void anchor.publish(anchorDigest(HASH), "1 record: diagnosis x");
    }
  });

  it("runtime: anchorDigest accepts only 64 lowercase hex", () => {
    expect(anchorDigest(HASH)).toBe(HASH);
    for (const bad of [
      "",
      HASH.toUpperCase(),
      HASH.slice(1),
      `${HASH}0`,
      JSON.stringify({ diagnosis: "x" }),
      "3b1c6a52-0000-4000-8000-000000000000",
      { hash: HASH },
      42,
      null,
      undefined,
      Buffer.from(HASH, "hex"),
    ]) {
      expect(() => anchorDigest(bad)).toThrow(ExternalAnchorInputError);
    }
  });

  it("runtime: publishCheckpoint passes exactly two values and nothing else", async () => {
    const calls: unknown[][] = [];
    const spy: ExternalAnchor = {
      provider: "spy",
      // Rest parameter on purpose: observe everything the caller passes.
      publish: (async (...args: unknown[]) => {
        calls.push(args);
        return { provider: "spy", hash: args[0], count: args[1], acceptedAt: "" } as ExternalAnchorReceipt;
      }) as ExternalAnchor["publish"],
    };

    await publishCheckpoint(spy, anchorDigest(HASH), 7);
    expect(calls).toEqual([[HASH, 7]]);

    // A caller that casts its way past the types still cannot pass more.
    const loose = publishCheckpoint as unknown as (...args: unknown[]) => Promise<unknown>;
    await expect(loose(spy, HASH, 7, { patientId: "p" })).rejects.toThrow(ExternalAnchorInputError);
    await expect(loose(spy, { hash: HASH, count: 7, diagnosis: "x" }, 7)).rejects.toThrow(
      ExternalAnchorInputError,
    );
    await expect(loose(spy, "diagnosis: x", 7)).rejects.toThrow(ExternalAnchorInputError);
    for (const count of [-1, 1.5, Number.NaN, "7", { n: 7 }]) {
      await expect(loose(spy, HASH, count)).rejects.toThrow(ExternalAnchorInputError);
    }
    expect(calls).toHaveLength(1);
  });

  it("NoopExternalAnchor makes no network call and keeps exactly {hash, count}", async () => {
    const noop = new NoopExternalAnchor();
    const receipt = await publishCheckpoint(noop, anchorDigest(HASH), 3);
    expect(receipt).toMatchObject({ provider: "noop", hash: HASH, count: 3 });
    expect(noop.published).toEqual([{ hash: HASH, count: 3 }]);
    expect(Object.keys(noop.published[0]!).sort()).toEqual(["count", "hash"]);
    expect(Object.isFrozen(noop.published[0])).toBe(true);
  });
});

describe("integrity-report-review policy", () => {
  const ORG = "11111111-1111-4111-8111-111111111111";
  const OTHER = "22222222-2222-4222-8222-222222222222";
  const ctx = (over: Partial<AuthzContext> & { role?: AuthzContext["user"]["role"]; org?: string | null }): AuthzContext => ({
    user: { id: "u", role: over.role ?? "HOSPITAL_ADMIN", organizationId: over.org === undefined ? ORG : over.org },
    action: over.action ?? "read",
    resource: { type: "IntegrityReport", id: ORG, organizationId: ORG },
    purpose: over.purpose ?? "OPERATIONS",
    relationship: { type: "NONE", active: false },
  });

  it("allows the org's own admin to read and seal under OPERATIONS", () => {
    expect(evaluate(ctx({}))).toMatchObject({ decision: "ALLOW", policy: "integrity-report-review" });
    expect(evaluate(ctx({ action: "create" }))).toMatchObject({ decision: "ALLOW", policy: "integrity-report-review" });
  });

  it("denies other orgs, other purposes, other roles and other actions", () => {
    expect(evaluate(ctx({ org: OTHER })).decision).toBe("DENY");
    expect(evaluate(ctx({ org: null })).decision).toBe("DENY");
    expect(evaluate(ctx({ purpose: "TREATMENT" })).decision).toBe("DENY");
    for (const role of ["DOCTOR", "NURSE", "PATIENT", "LAB_TECH", "RESEARCHER"] as const) {
      expect(evaluate(ctx({ role })).decision).toBe("DENY");
      expect(evaluate(ctx({ role, action: "create" })).decision).toBe("DENY");
    }
    for (const action of ["update", "delete", "list", "export"] as const) {
      expect(evaluate(ctx({ action }))).toMatchObject({ decision: "DENY", policy: "rbac-ceiling" });
    }
  });
});

describe("failure codes and guarantees", () => {
  it("every component failure maps to exactly one guarantee", () => {
    const record: RecordFailure[] = [
      "SEQUENCE_GAP", "RECORD_HASH_MISMATCH", "BROKEN_LINK",
      "SIGNATURE_MISSING", "WRONG_SIGNING_KEY", "SIGNATURE_INVALID",
    ];
    const audit: AuditEventFailure[] = [
      "SEQUENCE_GAP", "EVENT_HASH_MISMATCH", "BROKEN_LINK",
      "SIGNATURE_MISSING", "WRONG_SIGNING_KEY", "SIGNATURE_INVALID",
    ];
    const merkle: MerkleFailure[] = [
      "BATCH_SEQUENCE_GAP", "RANGE_GAP", "RANGE_OVERLAP", "LEAF_COUNT_INCONSISTENT",
      "LEAF_COUNT_MISMATCH", "ROOT_MISMATCH", "LEAF_HASH_MISMATCH",
      "SIGNATURE_MISSING", "WRONG_SIGNING_KEY", "SIGNATURE_INVALID",
    ];
    const table = FAILURE_CODE_GUARANTEES as Record<string, string>;
    for (const f of record) {
      const code = f === "RECORD_HASH_MISMATCH" ? f : `RECORD_${f}`;
      expect(table[code], code).toMatch(/^(integrity|authenticity)$/);
    }
    for (const f of audit) expect(table[`AUDIT_${f}`], f).toBe("traceability");
    for (const f of merkle) expect(table[`MERKLE_${f}`], f).toMatch(/^(integrity|authenticity)$/);
    expect(table.RECORD_SIGNATURE_INVALID).toBe("authenticity");
    expect(table.MERKLE_SIGNATURE_MISSING).toBe("authenticity");
    expect(table.MERKLE_LEAF_COUNT_MISMATCH).toBe("integrity");
  });

  it("a missing batch signature is INVALID, never 'unsigned'", () => {
    const batch: MerkleBatchRow = {
      id: "b", organizationId: "o", batchSeq: 1, fromChainSeq: 1, toChainSeq: 1, leafCount: 1,
      root: "0".repeat(64), signature: new Uint8Array(0), signingKeyRef: "kms://k", keyVersion: 1,
      signedAt: new Date(),
    };
    const report = checkMerkleBatches({
      organizationId: "o",
      batches: [batch],
      records: [{ chainSeq: 1, recordHash: HASH, ownHash: HASH }],
      key: { keyRef: "kms://k", keyVersion: 1, publicKeyPem: "unused" },
      storedHead: { batchCount: 1, sealedThrough: 1 },
    });
    expect(report.valid).toBe(false);
    expect(report.firstBrokenBatch!.failures).toContain("SIGNATURE_MISSING");
    const section = merkleSection({ ...report, verifiedAt: "" });
    expect(section.verdict).toBe("INVALID");
    expect(section.failureCodes).toContain("MERKLE_SIGNATURE_MISSING");
  });

  it("range bookkeeping: gap, overlap, sequence gap, inconsistent leafCount", () => {
    const base = { organizationId: "o", signature: new Uint8Array(64), signingKeyRef: "k", keyVersion: 1, signedAt: new Date(), root: HASH };
    const report = checkMerkleBatches({
      organizationId: "o",
      batches: [
        { ...base, id: "1", batchSeq: 1, fromChainSeq: 1, toChainSeq: 3, leafCount: 3 },
        { ...base, id: "2", batchSeq: 2, fromChainSeq: 5, toChainSeq: 6, leafCount: 2 }, // gap (4)
        { ...base, id: "3", batchSeq: 3, fromChainSeq: 6, toChainSeq: 7, leafCount: 2 }, // overlap (6)
        { ...base, id: "5", batchSeq: 5, fromChainSeq: 8, toChainSeq: 9, leafCount: 3 }, // seq gap + count
      ],
      records: [],
      key: null,
      storedHead: null,
    });
    const failures = report.batches.map((b) => b.failures);
    expect(failures[1]).toContain("RANGE_GAP");
    expect(failures[2]).toContain("RANGE_OVERLAP");
    expect(failures[3]).toEqual(expect.arrayContaining(["BATCH_SEQUENCE_GAP", "LEAF_COUNT_INCONSISTENT"]));
    expect(report.storedHeadMatches).toBe(false);
  });
});
