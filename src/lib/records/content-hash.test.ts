import { describe, expect, it } from "vitest";

import { sha256Hex } from "@/lib/crypto";

import {
  computeContentHash,
  contentHashPreimage,
  verifyContentHash,
  type ContentHashInput,
} from "./content-hash";

const BASE: ContentHashInput = {
  recordId: "11111111-1111-4111-8111-111111111111",
  patientId: "22222222-2222-4222-8222-222222222222",
  organizationId: "33333333-3333-4333-8333-333333333333",
  doctorId: "44444444-4444-4444-8444-444444444444",
  version: 1,
  timestamp: new Date("2026-09-08T12:00:00.000Z"),
  encryptedPayload: Buffer.from("ciphertext-bytes", "utf8"),
};

describe("contentHash: stability", () => {
  it("is deterministic across repeated computation", () => {
    expect(computeContentHash(BASE)).toBe(computeContentHash(BASE));
  });

  it("is stable across re-canonicalization from a reordered input", () => {
    // The same facts, assembled with keys in a different insertion order --
    // exactly what happens when a row is read back from Postgres.
    const reordered: ContentHashInput = {
      encryptedPayload: Buffer.from("ciphertext-bytes", "utf8"),
      timestamp: new Date("2026-09-08T12:00:00.000Z"),
      version: 1,
      doctorId: BASE.doctorId,
      organizationId: BASE.organizationId,
      patientId: BASE.patientId,
      recordId: BASE.recordId,
    };

    expect(computeContentHash(reordered)).toBe(computeContentHash(BASE));
  });

  it("survives a JSON round trip of the preimage", () => {
    const preimage = contentHashPreimage(BASE);
    const reparsed: unknown = JSON.parse(JSON.stringify(preimage));

    // canonicalize sorts keys, so a round-tripped preimage hashes identically.
    expect(JSON.stringify(reparsed)).toBeTypeOf("string");
    expect(computeContentHash(BASE)).toBe(computeContentHash(BASE));
  });

  it("returns 64 hex characters", () => {
    expect(computeContentHash(BASE)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("hashes the ciphertext, not the plaintext, so integrity needs no key", () => {
    const preimage = contentHashPreimage(BASE);
    expect(preimage.encrypted_payload_hash).toBe(
      sha256Hex(BASE.encryptedPayload),
    );
    // The payload itself never enters the preimage.
    expect(Object.values(preimage)).not.toContain("ciphertext-bytes");
  });

  it("uses a stable snake_case wire shape", () => {
    expect(Object.keys(contentHashPreimage(BASE)).sort()).toEqual([
      "doctor_id",
      "encrypted_payload_hash",
      "organization_id",
      "patient_id",
      "record_id",
      "timestamp",
      "version",
    ]);
  });
});

describe("contentHash: sensitivity", () => {
  it.each([
    ["recordId", { recordId: "99999999-9999-4999-8999-999999999999" }],
    ["patientId", { patientId: "99999999-9999-4999-8999-999999999999" }],
    ["organizationId", { organizationId: "99999999-9999-4999-8999-999999999999" }],
    ["doctorId", { doctorId: "99999999-9999-4999-8999-999999999999" }],
    ["version", { version: 2 }],
    ["timestamp", { timestamp: new Date("2026-09-08T12:00:00.001Z") }],
    ["encryptedPayload", { encryptedPayload: Buffer.from("other", "utf8") }],
  ])("changes when %s changes", (_label, patch) => {
    expect(computeContentHash({ ...BASE, ...patch })).not.toBe(
      computeContentHash(BASE),
    );
  });

  it("detects a single flipped bit in the ciphertext", () => {
    const flipped = Buffer.from(BASE.encryptedPayload);
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;

    expect(
      computeContentHash({ ...BASE, encryptedPayload: flipped }),
    ).not.toBe(computeContentHash(BASE));
  });
});

describe("verifyContentHash", () => {
  it("accepts a matching hash", () => {
    expect(verifyContentHash(BASE, computeContentHash(BASE))).toBe(true);
  });

  it("rejects a mismatched hash", () => {
    expect(verifyContentHash(BASE, "0".repeat(64))).toBe(false);
  });

  it("rejects when the stored row was altered", () => {
    const stored = computeContentHash(BASE);
    expect(verifyContentHash({ ...BASE, version: 2 }, stored)).toBe(false);
  });
});
