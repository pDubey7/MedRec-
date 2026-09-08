import { describe, expect, it } from "vitest";

import {
  canonicalize,
  equalDigests,
  hashObject,
  hashObjectHex,
  sha256,
  sha256Hex,
  SHA256_BYTES,
} from "./hash";

describe("sha256", () => {
  it("matches the known digest of the empty string", () => {
    expect(sha256Hex("")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });

  it("matches the known digest of 'abc'", () => {
    expect(sha256Hex("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });

  it("returns 32 bytes and is deterministic", () => {
    const digest = sha256("patient record");
    expect(digest).toHaveLength(SHA256_BYTES);
    expect(sha256("patient record")).toEqual(digest);
  });

  it("changes completely when one bit of input changes", () => {
    expect(sha256Hex("record-a")).not.toBe(sha256Hex("record-b"));
  });

  it("treats a string and its UTF-8 bytes identically", () => {
    expect(sha256Hex("clinical")).toBe(sha256Hex(Buffer.from("clinical", "utf8")));
  });
});

describe("canonicalize: key-order independence", () => {
  it("is identical regardless of insertion order", () => {
    const a = { patientId: "p1", diagnosis: "flu", recordedAt: "2026-01-01" };
    const b = { recordedAt: "2026-01-01", patientId: "p1", diagnosis: "flu" };
    const c = { diagnosis: "flu", recordedAt: "2026-01-01", patientId: "p1" };

    expect(canonicalize(a)).toBe(canonicalize(b));
    expect(canonicalize(b)).toBe(canonicalize(c));
  });

  it("hashes to the same digest regardless of key order", () => {
    expect(hashObjectHex({ a: 1, b: 2 })).toBe(hashObjectHex({ b: 2, a: 1 }));
  });

  it("sorts nested object keys too", () => {
    const a = { outer: { z: 1, a: { y: 2, b: 3 } } };
    const b = { outer: { a: { b: 3, y: 2 }, z: 1 } };

    expect(canonicalize(a)).toBe(canonicalize(b));
  });

  it("survives a JSON round trip, as a record read back from Postgres would", () => {
    const original = { z: "last", a: "first", m: { q: 1, b: 2 } };
    const reparsed: unknown = JSON.parse(JSON.stringify(original));

    expect(hashObject(reparsed)).toEqual(hashObject(original));
  });

  it("emits keys in sorted order", () => {
    expect(canonicalize({ c: 3, a: 1, b: 2 })).toBe('{"a":1,"b":2,"c":3}');
  });
});

describe("canonicalize: order-sensitive where it must be", () => {
  it("does NOT reorder arrays -- array order is meaningful", () => {
    expect(canonicalize([1, 2, 3])).not.toBe(canonicalize([3, 2, 1]));
  });

  it("distinguishes records that differ only in array order", () => {
    expect(hashObjectHex({ medications: ["a", "b"] })).not.toBe(
      hashObjectHex({ medications: ["b", "a"] }),
    );
  });
});

describe("canonicalize: value handling", () => {
  it("encodes primitives the way JSON does", () => {
    expect(canonicalize(null)).toBe("null");
    expect(canonicalize(true)).toBe("true");
    expect(canonicalize(false)).toBe("false");
    expect(canonicalize(42)).toBe("42");
    expect(canonicalize(-0.5)).toBe("-0.5");
    expect(canonicalize("hi")).toBe('"hi"');
  });

  it("escapes strings so delimiters cannot be smuggled in", () => {
    expect(canonicalize({ 'a":1,"b': 2 })).toBe('{"a\\":1,\\"b":2}');
  });

  it("omits undefined object properties, like JSON.stringify", () => {
    expect(canonicalize({ a: 1, b: undefined })).toBe('{"a":1}');
  });

  it("renders undefined array elements as null, preserving length", () => {
    expect(canonicalize([1, undefined, 3])).toBe("[1,null,3]");
  });

  it("serialises Date via toISOString", () => {
    expect(canonicalize(new Date("2026-01-01T00:00:00.000Z"))).toBe(
      '"2026-01-01T00:00:00.000Z"',
    );
  });

  it("serialises Buffer as base64", () => {
    expect(canonicalize(Buffer.from("hi", "utf8"))).toBe('"aGk="');
  });

  it("handles empty containers", () => {
    expect(canonicalize({})).toBe("{}");
    expect(canonicalize([])).toBe("[]");
  });

  it("allows the same object referenced twice (not a cycle)", () => {
    const shared = { v: 1 };
    expect(canonicalize({ a: shared, b: shared })).toBe(
      '{"a":{"v":1},"b":{"v":1}}',
    );
  });

  it("does not confuse an object with its stringified form", () => {
    expect(hashObjectHex({ a: 1 })).not.toBe(hashObjectHex('{"a":1}'));
  });
});

describe("canonicalize: rejects the ambiguous", () => {
  it.each([
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["-Infinity", Number.NEGATIVE_INFINITY],
  ])("throws on %s rather than silently emitting null", (_label, value) => {
    expect(() => canonicalize(value)).toThrow(TypeError);
  });

  it("throws on a circular structure", () => {
    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;

    expect(() => canonicalize(cyclic)).toThrow(/circular/i);
  });

  it("throws on a cycle nested in an array", () => {
    const items: unknown[] = [];
    items.push(items);

    expect(() => canonicalize({ items })).toThrow(/circular/i);
  });

  it.each([
    ["undefined", undefined],
    ["a function", () => "x"],
    ["a symbol", Symbol("s")],
    ["a bigint", 10n],
  ])("throws on %s rather than dropping it", (_label, value) => {
    expect(() => canonicalize(value)).toThrow(TypeError);
  });

  it("throws on an invalid Date", () => {
    expect(() => canonicalize(new Date("nonsense"))).toThrow(TypeError);
  });
});

describe("equalDigests", () => {
  it("is true for equal digests and false otherwise", () => {
    expect(equalDigests(sha256("a"), sha256("a"))).toBe(true);
    expect(equalDigests(sha256("a"), sha256("b"))).toBe(false);
  });

  it("returns false on a length mismatch instead of throwing", () => {
    expect(equalDigests(Buffer.alloc(32), Buffer.alloc(16))).toBe(false);
  });
});
