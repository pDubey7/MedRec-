import { describe, expect, it } from "vitest";

import {
  AUTH_TAG_BYTES,
  DecryptionError,
  decrypt,
  decryptFromString,
  deserialize,
  encrypt,
  encryptToString,
  generateKey,
  IV_BYTES,
  serialize,
} from "./symmetric";

/** Flips one bit in a copy of `buffer`, leaving the original untouched. */
function corrupt(buffer: Buffer, index = 0): Buffer {
  const copy = Buffer.from(buffer);
  copy[index] = (copy[index] ?? 0) ^ 0x01;
  return copy;
}

describe("symmetric: round trip", () => {
  it("decrypts what it encrypted", () => {
    const key = generateKey();
    const parts = encrypt(key, "a patient's blood pressure reading");

    expect(decrypt(key, parts).toString("utf8")).toBe(
      "a patient's blood pressure reading",
    );
  });

  it("handles binary, empty and multi-byte UTF-8 payloads", () => {
    const key = generateKey();

    for (const payload of [
      Buffer.from([0x00, 0xff, 0x7f, 0x80]),
      Buffer.alloc(0),
      Buffer.from("día — 患者 — 🩺", "utf8"),
      Buffer.alloc(100_000, 0x41),
    ]) {
      expect(decrypt(key, encrypt(key, payload)).equals(payload)).toBe(true);
    }
  });

  it("produces a fresh IV per call, so identical plaintexts differ", () => {
    const key = generateKey();
    const a = encrypt(key, "same plaintext");
    const b = encrypt(key, "same plaintext");

    expect(a.iv).not.toEqual(b.iv);
    expect(a.ciphertext).not.toEqual(b.ciphertext);
  });

  it("uses a 96-bit IV and a 128-bit tag", () => {
    const parts = encrypt(generateKey(), "x");
    expect(parts.iv).toHaveLength(IV_BYTES);
    expect(parts.authTag).toHaveLength(AUTH_TAG_BYTES);
  });
});

describe("symmetric: tampering must fail", () => {
  it("rejects a modified ciphertext", () => {
    const key = generateKey();
    const parts = encrypt(key, "original clinical note");

    expect(() =>
      decrypt(key, { ...parts, ciphertext: corrupt(parts.ciphertext) }),
    ).toThrow(DecryptionError);
  });

  it("rejects a modified auth tag", () => {
    const key = generateKey();
    const parts = encrypt(key, "original clinical note");

    expect(() =>
      decrypt(key, { ...parts, authTag: corrupt(parts.authTag) }),
    ).toThrow(DecryptionError);
  });

  it("rejects a modified IV", () => {
    const key = generateKey();
    const parts = encrypt(key, "original clinical note");

    expect(() => decrypt(key, { ...parts, iv: corrupt(parts.iv) })).toThrow(
      DecryptionError,
    );
  });

  it("rejects a truncated ciphertext", () => {
    const key = generateKey();
    const parts = encrypt(key, "original clinical note");

    expect(() =>
      decrypt(key, { ...parts, ciphertext: parts.ciphertext.subarray(0, 4) }),
    ).toThrow(DecryptionError);
  });

  it("rejects the wrong key", () => {
    const parts = encrypt(generateKey(), "original clinical note");
    expect(() => decrypt(generateKey(), parts)).toThrow(DecryptionError);
  });

  it("fails identically for a wrong key and a forged tag, leaking nothing", () => {
    const key = generateKey();
    const parts = encrypt(key, "original clinical note");

    const wrongKey = (() => {
      try {
        decrypt(generateKey(), parts);
        return null;
      } catch (error) {
        return (error as Error).message;
      }
    })();

    const forgedTag = (() => {
      try {
        decrypt(key, { ...parts, authTag: corrupt(parts.authTag) });
        return null;
      } catch (error) {
        return (error as Error).message;
      }
    })();

    expect(wrongKey).toBe(forgedTag);
    expect(wrongKey).toBe("Decryption failed");
  });
});

describe("symmetric: additional authenticated data", () => {
  it("round-trips when the AAD matches", () => {
    const key = generateKey();
    const aad = Buffer.from("record:123");
    const parts = encrypt(key, "note", aad);

    expect(decrypt(key, parts, aad).toString("utf8")).toBe("note");
  });

  it("rejects a mismatched AAD, so ciphertext cannot be transplanted", () => {
    const key = generateKey();
    const parts = encrypt(key, "note", Buffer.from("record:123"));

    expect(() => decrypt(key, parts, Buffer.from("record:456"))).toThrow(
      DecryptionError,
    );
  });

  it("rejects a missing AAD", () => {
    const key = generateKey();
    const parts = encrypt(key, "note", Buffer.from("record:123"));

    expect(() => decrypt(key, parts)).toThrow(DecryptionError);
  });
});

describe("symmetric: serialization", () => {
  it("emits the v1.<iv>.<tag>.<ct> wire format", () => {
    const serialized = serialize(encrypt(generateKey(), "x"));
    const segments = serialized.split(".");

    expect(segments).toHaveLength(4);
    expect(segments[0]).toBe("v1");
    expect(Buffer.from(segments[1]!, "base64")).toHaveLength(IV_BYTES);
    expect(Buffer.from(segments[2]!, "base64")).toHaveLength(AUTH_TAG_BYTES);
  });

  it("round-trips through the string form", () => {
    const key = generateKey();
    const serialized = encryptToString(key, "serialized note");

    expect(decryptFromString(key, serialized).toString("utf8")).toBe(
      "serialized note",
    );
  });

  it("survives deserialize(serialize(x))", () => {
    const parts = encrypt(generateKey(), "x");
    expect(deserialize(serialize(parts))).toEqual(parts);
  });

  it.each([
    ["too few segments", "v1.aaa.bbb"],
    ["too many segments", "v1.aaa.bbb.ccc.ddd"],
    ["unknown version", "v2.aaa.bbb.ccc"],
    ["empty string", ""],
    ["not the format at all", "just-a-string"],
  ])("rejects a malformed payload: %s", (_label, malformed) => {
    expect(() => deserialize(malformed)).toThrow(DecryptionError);
  });

  it("rejects an IV of the wrong length", () => {
    const short = Buffer.alloc(4).toString("base64");
    const tag = Buffer.alloc(AUTH_TAG_BYTES).toString("base64");
    expect(() => deserialize(`v1.${short}.${tag}.AAAA`)).toThrow(
      DecryptionError,
    );
  });

  it("detects tampering after a round trip through the string form", () => {
    const key = generateKey();
    const serialized = encryptToString(key, "clinical note");
    const [version, iv, tag, ct] = serialized.split(".");

    const tamperedCiphertext = corrupt(Buffer.from(ct!, "base64")).toString(
      "base64",
    );

    expect(() =>
      decryptFromString(key, `${version}.${iv}.${tag}.${tamperedCiphertext}`),
    ).toThrow(DecryptionError);
  });
});

describe("symmetric: key validation", () => {
  it.each([16, 24, 31, 33, 0])("rejects a %i-byte key", (size) => {
    expect(() => encrypt(Buffer.alloc(size), "x")).toThrow(/32-byte key/);
  });

  it("generates distinct 32-byte keys", () => {
    const a = generateKey();
    const b = generateKey();

    expect(a).toHaveLength(32);
    expect(a).not.toEqual(b);
  });
});
