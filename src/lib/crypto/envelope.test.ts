import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { beforeEach, describe, expect, it } from "vitest";

import {
  decryptJson,
  decryptRecord,
  encryptJson,
  encryptRecord,
  rewrapRecord,
  type EncryptedRecord,
} from "./envelope";
import { LocalKmsProvider } from "./kms";
import { DecryptionError } from "./symmetric";

function freshKms(masterKey?: Buffer): LocalKmsProvider {
  return new LocalKmsProvider({
    keystorePath: join(
      mkdtempSync(join(tmpdir(), "medrec-envelope-")),
      "keystore.json",
    ),
    ...(masterKey ? { masterKey } : {}),
  });
}

const CHART = {
  patientId: "p-1",
  diagnosis: "Type 2 diabetes",
  notes: "Patient reports improved glucose control.",
};

let kms: LocalKmsProvider;

beforeEach(() => {
  kms = freshKms();
});

describe("envelope: round trip", () => {
  it("decrypts what it encrypted", async () => {
    const record = await encryptRecord("a long clinical narrative", { kms });

    expect((await decryptRecord(record, { kms })).toString("utf8")).toBe(
      "a long clinical narrative",
    );
  });

  it("round-trips JSON records", async () => {
    const record = await encryptJson(CHART, { kms });
    expect(await decryptJson(record, { kms })).toEqual(CHART);
  });

  it("handles a large payload", async () => {
    const large = Buffer.alloc(2_000_000, 0x7a);
    const record = await encryptRecord(large, { kms });

    // Buffer.equals, not toEqual: deep-equality on two million elements is
    // orders of magnitude slower than the decryption being tested.
    expect((await decryptRecord(record, { kms })).equals(large)).toBe(true);
  });

  it("handles an empty payload", async () => {
    const record = await encryptRecord(Buffer.alloc(0), { kms });
    expect(await decryptRecord(record, { kms })).toHaveLength(0);
  });
});

describe("envelope: the DEK never escapes", () => {
  it("exposes only version, wrappedDek and payload", async () => {
    const record = await encryptRecord("secret note", { kms });

    expect(Object.keys(record).sort()).toEqual([
      "payload",
      "version",
      "wrappedDek",
    ]);
  });

  it("has no property holding raw key bytes", async () => {
    const record: EncryptedRecord = await encryptRecord("secret note", { kms });
    const serialized = JSON.stringify(record);

    // The wrapped DEK is ciphertext; unwrapping it must require the KMS.
    const dek = await kms.unwrap(record.wrappedDek);
    expect(serialized).not.toContain(dek.toString("base64"));
    expect(serialized).not.toContain(dek.toString("hex"));
  });

  it("uses a distinct DEK per record, so one leak exposes one record", async () => {
    const first = await encryptRecord("note one", { kms });
    const second = await encryptRecord("note two", { kms });

    const dekOne = await kms.unwrap(first.wrappedDek);
    const dekTwo = await kms.unwrap(second.wrappedDek);

    expect(dekOne).not.toEqual(dekTwo);

    // And the leaked DEK is useless against the other record.
    await expect(
      decryptRecord({ ...second, wrappedDek: first.wrappedDek }, { kms }),
    ).rejects.toThrow(DecryptionError);
  });

  it("encrypts identical plaintext to different ciphertext", async () => {
    const a = await encryptRecord("identical", { kms });
    const b = await encryptRecord("identical", { kms });

    expect(a.payload).not.toBe(b.payload);
    expect(a.wrappedDek).not.toBe(b.wrappedDek);
  });

  it("does not leave the plaintext visible in the stored record", async () => {
    const record = await encryptRecord("Type 2 diabetes", { kms });
    expect(JSON.stringify(record)).not.toContain("diabetes");
  });
});

describe("envelope: tampering must fail", () => {
  it("rejects a tampered payload", async () => {
    const record = await encryptRecord("original", { kms });
    const [version, iv, tag, ct] = record.payload.split(".");

    const flipped = Buffer.from(ct!, "base64");
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;

    await expect(
      decryptRecord(
        {
          ...record,
          payload: `${version}.${iv}.${tag}.${flipped.toString("base64")}`,
        },
        { kms },
      ),
    ).rejects.toThrow(DecryptionError);
  });

  it("rejects a tampered auth tag on the payload", async () => {
    const record = await encryptRecord("original", { kms });
    const [version, iv, tag, ct] = record.payload.split(".");

    const flipped = Buffer.from(tag!, "base64");
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;

    await expect(
      decryptRecord(
        {
          ...record,
          payload: `${version}.${iv}.${flipped.toString("base64")}.${ct}`,
        },
        { kms },
      ),
    ).rejects.toThrow(DecryptionError);
  });

  it("rejects a tampered wrapped DEK", async () => {
    const record = await encryptRecord("original", { kms });
    const [version, iv, tag, ct] = record.wrappedDek.split(".");

    const flipped = Buffer.from(ct!, "base64");
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;

    await expect(
      decryptRecord(
        {
          ...record,
          wrappedDek: `${version}.${iv}.${tag}.${flipped.toString("base64")}`,
        },
        { kms },
      ),
    ).rejects.toThrow(DecryptionError);
  });

  it("rejects a record whose DEK was wrapped under a different master key", async () => {
    const record = await encryptRecord("original", { kms });

    await expect(
      decryptRecord(record, { kms: freshKms(Buffer.alloc(32, 3)) }),
    ).rejects.toThrow(DecryptionError);
  });

  it("rejects a malformed payload", async () => {
    const record = await encryptRecord("original", { kms });

    await expect(
      decryptRecord({ ...record, payload: "not-a-ciphertext" }, { kms }),
    ).rejects.toThrow(DecryptionError);
  });
});

describe("envelope: AAD binds a record to its context", () => {
  it("round-trips with matching AAD", async () => {
    const record = await encryptRecord("note", { kms, aad: "record:abc" });

    expect(
      (await decryptRecord(record, { kms, aad: "record:abc" })).toString("utf8"),
    ).toBe("note");
  });

  it("refuses a payload transplanted onto another record id", async () => {
    const record = await encryptRecord("note", { kms, aad: "record:abc" });

    await expect(
      decryptRecord(record, { kms, aad: "record:xyz" }),
    ).rejects.toThrow(DecryptionError);
  });

  it("refuses when the AAD is dropped entirely", async () => {
    const record = await encryptRecord("note", { kms, aad: "record:abc" });
    await expect(decryptRecord(record, { kms })).rejects.toThrow(
      DecryptionError,
    );
  });
});

describe("envelope: rotation", () => {
  it("re-wraps the DEK without touching the payload", async () => {
    const record = await encryptRecord("stable payload", { kms });
    const rotated = await rewrapRecord(record, { kms });

    // The expensive part -- the record itself -- is untouched.
    expect(rotated.payload).toBe(record.payload);
    expect(rotated.wrappedDek).not.toBe(record.wrappedDek);

    expect((await decryptRecord(rotated, { kms })).toString("utf8")).toBe(
      "stable payload",
    );
  });

  it("supports migrating a record to a new master key", async () => {
    const oldKms = freshKms(Buffer.alloc(32, 1));
    const record = await encryptRecord("chart contents", { kms: oldKms });

    // Rotation: unwrap with the old key, re-wrap with the new one.
    const newKms = freshKms(Buffer.alloc(32, 2));
    const dek = await oldKms.unwrap(record.wrappedDek);
    const rotated = { ...record, wrappedDek: await newKms.wrap(dek) };

    expect((await decryptRecord(rotated, { kms: newKms })).toString("utf8")).toBe(
      "chart contents",
    );
    // The old master key no longer opens it.
    await expect(decryptRecord(rotated, { kms: oldKms })).rejects.toThrow(
      DecryptionError,
    );
  });
});
