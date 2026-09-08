import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Hashing and canonicalisation — the foundation of tamper-evidence.
 *
 * A hash only proves integrity if the *same logical record* always produces
 * the same bytes. `JSON.stringify` does not guarantee that: key order follows
 * insertion order, so two objects that are equal in every meaningful sense can
 * serialise differently and hash differently. A record round-tripped through
 * Postgres, a cache or a JSON parser could then fail its own integrity check.
 *
 * `canonicalize` removes that ambiguity, and is what every hash of structured
 * data must go through.
 */

export const SHA256_BYTES = 32;

export function sha256(data: Buffer | string): Buffer {
  return createHash("sha256").update(data).digest();
}

export function sha256Hex(data: Buffer | string): string {
  return sha256(data).toString("hex");
}

/**
 * Deterministic JSON: object keys sorted, no incidental whitespace.
 *
 * Rules, chosen so that anything ambiguous fails loudly rather than hashing to
 * something surprising:
 *
 *   - Object keys are sorted by Unicode code point (`Array.prototype.sort`).
 *   - Arrays keep their order — order is meaningful in an array.
 *   - `undefined` object properties are omitted, matching `JSON.stringify`.
 *   - `undefined` *array elements* become `null`, also matching JSON, since
 *     dropping them would silently change the array's length.
 *   - `Date` serialises via `toISOString()`.
 *   - `NaN`/`Infinity` throw. `JSON.stringify` turns them into `null`, which
 *     would let two different records hash identically.
 *   - Circular references throw.
 *   - Functions and symbols throw rather than vanishing.
 */
export function canonicalize(value: unknown): string {
  return canonicalizeValue(value, new WeakSet<object>());
}

function canonicalizeValue(value: unknown, seen: WeakSet<object>): string {
  if (value === null) return "null";

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";

    case "number":
      if (!Number.isFinite(value)) {
        throw new TypeError(
          `Cannot canonicalize non-finite number: ${String(value)}`,
        );
      }
      // JSON.stringify gives the shortest round-trippable representation,
      // which is stable across engines for finite doubles.
      return JSON.stringify(value);

    case "string":
      return JSON.stringify(value);

    case "bigint":
      throw new TypeError("Cannot canonicalize a bigint");

    case "undefined":
      throw new TypeError("Cannot canonicalize undefined at the top level");

    case "function":
    case "symbol":
      throw new TypeError(`Cannot canonicalize a ${typeof value}`);

    case "object":
      break;
  }

  const object = value as object;

  if (seen.has(object)) {
    throw new TypeError("Cannot canonicalize a circular structure");
  }
  seen.add(object);

  try {
    if (object instanceof Date) {
      if (Number.isNaN(object.getTime())) {
        throw new TypeError("Cannot canonicalize an invalid Date");
      }
      return JSON.stringify(object.toISOString());
    }

    if (Buffer.isBuffer(object)) {
      return JSON.stringify(object.toString("base64"));
    }

    if (Array.isArray(object)) {
      const items = object.map((item) =>
        item === undefined ? "null" : canonicalizeValue(item, seen),
      );
      return `[${items.join(",")}]`;
    }

    const record = object as Record<string, unknown>;
    const entries = Object.keys(record)
      .sort()
      .filter((key) => record[key] !== undefined)
      .map(
        (key) =>
          `${JSON.stringify(key)}:${canonicalizeValue(record[key], seen)}`,
      );

    return `{${entries.join(",")}}`;
  } finally {
    // Released on exit so sibling references to the same object are fine;
    // only genuine cycles are rejected.
    seen.delete(object);
  }
}

/** SHA-256 over the canonical form. The hash to sign for tamper-evidence. */
export function hashObject(value: unknown): Buffer {
  return sha256(canonicalize(value));
}

export function hashObjectHex(value: unknown): string {
  return hashObject(value).toString("hex");
}

/**
 * Constant-time comparison, for digests and other secret-adjacent values.
 * A length mismatch short-circuits, which is safe: lengths are not secret.
 */
export function equalDigests(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}
