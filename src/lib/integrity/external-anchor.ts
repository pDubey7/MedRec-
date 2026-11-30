/**
 * Publishing integrity checkpoints OUTSIDE the database (a transparency log,
 * a timestamping authority, a public ledger, a newspaper).
 *
 * ─── Only a hash and a count can ever leave ───────────────────────────────
 *
 * An external anchor is a third party. It must never receive record data,
 * patient identifiers, ids or anything else from a row. The interface makes
 * that a property of the TYPES, not a convention:
 *
 *   - `publish(hash, count)` takes exactly two POSITIONAL parameters. There
 *     is no object parameter, so there is no "extra field" to smuggle data
 *     in, and a third argument is a compile error.
 *   - `hash` is an `AnchorDigest`: a branded string that can only be made by
 *     `anchorDigest()`, which accepts exactly 64 lowercase hex characters (a
 *     SHA-256 digest: a batch root or an anchored head hash). A plain string,
 *     a record id, or JSON of a record is not assignable to it.
 *   - `count` is a non-negative safe integer (leaf count or anchored count).
 *
 * `publishCheckpoint()` re-checks both at runtime (TypeScript types do not
 * exist at runtime, and a caller could cast) and invokes the provider with
 * exactly those two values, so even an `as any` caller cannot pass more.
 *
 * Only `NoopExternalAnchor` exists. It makes NO network call: it remembers
 * what it was given (for tests and the job's log) and returns a receipt.
 */

declare const anchorDigestBrand: unique symbol;

/** A 64-hex SHA-256 digest. Constructible only via `anchorDigest()`. */
export type AnchorDigest = string & { readonly [anchorDigestBrand]: true };

const DIGEST_RE = /^[0-9a-f]{64}$/;

export class ExternalAnchorInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ExternalAnchorInputError";
  }
}

export function anchorDigest(value: unknown): AnchorDigest {
  if (typeof value !== "string" || !DIGEST_RE.test(value)) {
    throw new ExternalAnchorInputError("An external anchor accepts only a 64-hex SHA-256 digest");
  }
  return value as AnchorDigest;
}

function anchorCount(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new ExternalAnchorInputError("An external anchor count must be a non-negative integer");
  }
  return value;
}

export interface ExternalAnchorReceipt {
  readonly provider: string;
  readonly hash: AnchorDigest;
  readonly count: number;
  readonly acceptedAt: string;
}

export interface ExternalAnchor {
  readonly provider: string;
  publish(hash: AnchorDigest, count: number): Promise<ExternalAnchorReceipt>;
}

/** Does nothing external. Keeps a frozen copy of each (hash, count) it saw. */
export class NoopExternalAnchor implements ExternalAnchor {
  readonly provider = "noop";
  readonly published: Array<Readonly<{ hash: AnchorDigest; count: number }>> = [];

  async publish(hash: AnchorDigest, count: number): Promise<ExternalAnchorReceipt> {
    this.published.push(Object.freeze({ hash, count }));
    return Object.freeze({
      provider: this.provider,
      hash,
      count,
      acceptedAt: new Date().toISOString(),
    });
  }
}

/**
 * The only call site the application uses. Validates at runtime and passes
 * exactly two arguments, whatever the caller handed in.
 */
export async function publishCheckpoint(
  anchor: ExternalAnchor,
  hash: AnchorDigest,
  count: number,
): Promise<ExternalAnchorReceipt> {
  if (arguments.length !== 3) {
    throw new ExternalAnchorInputError("publishCheckpoint takes exactly (anchor, hash, count)");
  }
  const safeHash = anchorDigest(hash);
  const safeCount = anchorCount(count);
  return anchor.publish(safeHash, safeCount);
}
