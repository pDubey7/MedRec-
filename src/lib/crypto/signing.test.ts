import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { beforeEach, describe, expect, it } from "vitest";

import { hashObject, sha256 } from "./hash";
import { LocalKmsProvider, type KeyRef } from "./kms";
import { sign, signObject, verify, verifyObject } from "./signing";

function freshKms(): LocalKmsProvider {
  return new LocalKmsProvider({
    keystorePath: join(
      mkdtempSync(join(tmpdir(), "medrec-signing-")),
      "keystore.json",
    ),
  });
}

const RECORD = {
  patientId: "p-1",
  diagnosis: "Type 2 diabetes",
  recordedAt: "2026-01-01T00:00:00.000Z",
};

let kms: LocalKmsProvider;
let keyRef: KeyRef;
let publicKey: string;

beforeEach(async () => {
  kms = freshKms();
  keyRef = await kms.generateSigningKey();
  publicKey = await kms.getPublicKey(keyRef);
});

describe("signing: valid signatures verify", () => {
  it("verifies a signature over a digest", async () => {
    const digest = sha256("a clinical record");
    const signature = await sign(keyRef, digest, { kms });

    expect(verify(publicKey, digest, signature)).toBe(true);
  });

  it("records the key reference and algorithm", async () => {
    const signature = await sign(keyRef, sha256("x"), { kms });

    expect(signature.keyRef).toBe(keyRef);
    expect(signature.algorithm).toBe("ed25519");
    expect(Buffer.from(signature.value, "base64")).toHaveLength(64);
    expect(Date.parse(signature.signedAt)).not.toBeNaN();
  });

  it("signs and verifies a structured record", async () => {
    const signature = await signObject(keyRef, RECORD, { kms });
    expect(verifyObject(publicKey, RECORD, signature)).toBe(true);
  });

  it("accepts a raw Buffer or base64 string signature", async () => {
    const digest = sha256("x");
    const signature = await sign(keyRef, digest, { kms });
    const bytes = Buffer.from(signature.value, "base64");

    expect(verify(publicKey, digest, bytes)).toBe(true);
    expect(verify(publicKey, digest, signature.value)).toBe(true);
  });

  it("verifies with only the public key -- no KMS access needed", async () => {
    const signature = await signObject(keyRef, RECORD, { kms });

    // `verify` takes no kms argument at all: an auditor holding just the PEM
    // can check the record independently.
    expect(verifyObject(publicKey, RECORD, signature)).toBe(true);
  });
});

describe("signing: tampering must fail", () => {
  it("rejects a signature over a MODIFIED hash", async () => {
    const signature = await sign(keyRef, sha256("original record"), { kms });

    expect(verify(publicKey, sha256("modified record"), signature)).toBe(false);
  });

  it("rejects a record whose contents changed after signing", async () => {
    const signature = await signObject(keyRef, RECORD, { kms });

    const tampered = { ...RECORD, diagnosis: "Healthy" };
    expect(verifyObject(publicKey, tampered, signature)).toBe(false);
  });

  it("rejects a record with a field added after signing", async () => {
    const signature = await signObject(keyRef, RECORD, { kms });

    expect(
      verifyObject(publicKey, { ...RECORD, billingCode: "99213" }, signature),
    ).toBe(false);
  });

  it("rejects a record with a field removed after signing", async () => {
    const signature = await signObject(keyRef, RECORD, { kms });

    const withoutDiagnosis: Record<string, unknown> = { ...RECORD };
    delete withoutDiagnosis.diagnosis;

    expect(verifyObject(publicKey, withoutDiagnosis, signature)).toBe(false);
  });

  it("still verifies when only key ORDER changed -- canonicalization", async () => {
    const signature = await signObject(keyRef, RECORD, { kms });

    const reordered = {
      recordedAt: RECORD.recordedAt,
      diagnosis: RECORD.diagnosis,
      patientId: RECORD.patientId,
    };
    expect(verifyObject(publicKey, reordered, signature)).toBe(true);
  });

  it("rejects a bit-flipped signature", async () => {
    const digest = sha256("record");
    const signature = await sign(keyRef, digest, { kms });

    const bytes = Buffer.from(signature.value, "base64");
    bytes[0] = (bytes[0] ?? 0) ^ 0x01;

    expect(verify(publicKey, digest, bytes)).toBe(false);
  });

  it("rejects a signature made by a different key", async () => {
    const otherRef = await kms.generateSigningKey();
    const digest = sha256("record");

    const otherSignature = await sign(otherRef, digest, { kms });
    expect(verify(publicKey, digest, otherSignature)).toBe(false);
  });

  it("rejects a valid signature checked against the wrong public key", async () => {
    const digest = sha256("record");
    const signature = await sign(keyRef, digest, { kms });

    const otherPublicKey = await kms.getPublicKey(
      await kms.generateSigningKey(),
    );
    expect(verify(otherPublicKey, digest, signature)).toBe(false);
  });

  it("rejects a signature of the wrong length", () => {
    expect(verify(publicKey, sha256("x"), Buffer.alloc(63))).toBe(false);
    expect(verify(publicKey, sha256("x"), Buffer.alloc(65))).toBe(false);
    expect(verify(publicKey, sha256("x"), Buffer.alloc(0))).toBe(false);
  });
});

describe("signing: malformed input returns false, never throws", () => {
  it.each([
    ["not a PEM", "not-a-public-key"],
    ["empty", ""],
    ["truncated PEM", "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"],
  ])("returns false for a %s public key", async (_label, badKey) => {
    const signature = await sign(keyRef, sha256("x"), { kms });
    expect(verify(badKey, sha256("x"), signature)).toBe(false);
  });

  it("returns false for a non-base64 signature string", () => {
    expect(verify(publicKey, sha256("x"), "!!!not-base64!!!")).toBe(false);
  });

  it("returns false rather than throwing on an uncanonicalizable record", async () => {
    const signature = await signObject(keyRef, RECORD, { kms });
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;

    expect(verifyObject(publicKey, cyclic, signature)).toBe(false);
  });
});

describe("signing: tamper-evidence end to end", () => {
  it("detects any single-field edit to a signed record", async () => {
    const chart = {
      patientId: "p-1",
      medications: ["metformin"],
      dosageMg: 500,
      active: true,
    };
    const signature = await signObject(keyRef, chart, { kms });

    expect(verifyObject(publicKey, chart, signature)).toBe(true);

    const edits: Array<Record<string, unknown>> = [
      { ...chart, dosageMg: 1000 },
      { ...chart, medications: ["insulin"] },
      { ...chart, medications: ["metformin", "insulin"] },
      { ...chart, active: false },
      { ...chart, patientId: "p-2" },
    ];

    for (const edited of edits) {
      expect(verifyObject(publicKey, edited, signature)).toBe(false);
    }
  });

  it("hashes and signs consistently across independent calls", async () => {
    const first = await signObject(keyRef, RECORD, { kms });
    const second = await signObject(keyRef, RECORD, { kms });

    // Ed25519 is deterministic, so the same record yields the same signature.
    expect(first.value).toBe(second.value);
    expect(hashObject(RECORD)).toEqual(hashObject(RECORD));
  });
});
