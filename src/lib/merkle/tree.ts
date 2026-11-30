import { merkleLeafHash, merkleNodeHash, SHA256_BYTES } from "@/lib/crypto";

/**
 * Merkle tree arithmetic, RFC 6962 / RFC 9162 §2.1 style.
 *
 * Only arithmetic lives here: how leaves are split, how proofs are built and
 * walked. Every hash goes through lib/crypto (`merkleLeafHash`,
 * `merkleNodeHash`), which applies the domain-separation prefixes:
 *
 *   leaf hash = sha256(0x00 || leaf)
 *   node hash = sha256(0x01 || left || right)
 *
 * ─── Construction ─────────────────────────────────────────────────────────
 *
 *   MTH([d0])    = leafHash(d0)
 *   MTH(D[0:n])  = nodeHash(MTH(D[0:k]), MTH(D[k:n]))
 *                  where k is the largest power of two STRICTLY below n.
 *
 * The last node of an odd level is NEVER duplicated. Duplicating it (as
 * Bitcoin does) makes [a, b, c] and [a, b, c, c] share a root, which is a
 * second preimage of the tree for free. With the split rule above, trees of
 * different sizes have different shapes, and the leaf count is signed
 * alongside the root anyway.
 *
 * Leaves are fixed 32-byte values (the stored record hashes). Fixing the
 * width means a 64-byte "left || right" concatenation can never be
 * submitted as a leaf, on top of the prefix separation.
 *
 * Empty trees are refused: a batch always has at least one leaf.
 */

export const MERKLE_LEAF_BYTES = SHA256_BYTES;

function assertLeaves(leaves: ReadonlyArray<Uint8Array>): void {
  if (leaves.length === 0) throw new RangeError("A Merkle tree needs at least one leaf");
  for (const leaf of leaves) {
    if (leaf.byteLength !== MERKLE_LEAF_BYTES) {
      throw new TypeError(`Merkle leaves must be ${MERKLE_LEAF_BYTES} bytes`);
    }
  }
}

/** Largest power of two strictly less than n (n >= 2). */
export function splitPoint(n: number): number {
  if (!Number.isSafeInteger(n) || n < 2) throw new RangeError("splitPoint needs n >= 2");
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** MTH over leafHashes[lo, hi). */
function subtreeRoot(leafHashes: ReadonlyArray<Buffer>, lo: number, hi: number): Buffer {
  const n = hi - lo;
  if (n === 1) return leafHashes[lo]!;
  const k = splitPoint(n);
  return merkleNodeHash(
    subtreeRoot(leafHashes, lo, lo + k),
    subtreeRoot(leafHashes, lo + k, hi),
  );
}

/** The Merkle tree hash of `leaves` (raw 32-byte leaves, in order). */
export function merkleRoot(leaves: ReadonlyArray<Uint8Array>): Buffer {
  assertLeaves(leaves);
  return subtreeRoot(leaves.map(merkleLeafHash), 0, leaves.length);
}

/**
 * Audit path for leaf `index` (RFC 9162 §2.1.3.1), innermost sibling first.
 * Length is ceil(log2(n)) or one less.
 */
export function inclusionProof(
  leaves: ReadonlyArray<Uint8Array>,
  index: number,
): Buffer[] {
  assertLeaves(leaves);
  if (!Number.isSafeInteger(index) || index < 0 || index >= leaves.length) {
    throw new RangeError("Leaf index out of range");
  }
  const leafHashes = leaves.map(merkleLeafHash);

  function path(m: number, lo: number, hi: number): Buffer[] {
    const n = hi - lo;
    if (n === 1) return [];
    const k = splitPoint(n);
    return m < k
      ? [...path(m, lo, lo + k), subtreeRoot(leafHashes, lo + k, hi)]
      : [...path(m - k, lo + k, hi), subtreeRoot(leafHashes, lo, lo + k)];
  }

  return path(index, 0, leaves.length);
}

export interface InclusionClaim {
  /** The raw 32-byte leaf (NOT its leaf hash). */
  leaf: Uint8Array;
  /** 0-based position within the tree. */
  index: number;
  leafCount: number;
  proof: ReadonlyArray<Uint8Array>;
  root: Uint8Array;
}

/**
 * Verifies an inclusion proof (RFC 9162 §2.1.3.2). Never throws: any
 * malformed input is simply `false`.
 *
 * The walk consumes the proof using only (index, leafCount), so a proof
 * built for one position or tree size fails for another, and the proof
 * length must be exactly right (the final `sn === 0` check).
 */
export function verifyInclusion(claim: InclusionClaim): boolean {
  try {
    const { leaf, index, leafCount, proof, root } = claim;
    if (!Number.isSafeInteger(leafCount) || leafCount < 1) return false;
    if (!Number.isSafeInteger(index) || index < 0 || index >= leafCount) return false;
    if (leaf.byteLength !== MERKLE_LEAF_BYTES || root.byteLength !== SHA256_BYTES) return false;

    let fn = index;
    let sn = leafCount - 1;
    let r: Buffer = merkleLeafHash(leaf);

    for (const sibling of proof) {
      if (sibling.byteLength !== SHA256_BYTES) return false;
      if (sn === 0) return false;
      if (fn % 2 === 1 || fn === sn) {
        r = merkleNodeHash(sibling, r);
        if (fn % 2 === 0) {
          while (fn % 2 === 0 && fn !== 0) {
            fn = Math.floor(fn / 2);
            sn = Math.floor(sn / 2);
          }
        }
      } else {
        r = merkleNodeHash(r, sibling);
      }
      fn = Math.floor(fn / 2);
      sn = Math.floor(sn / 2);
    }

    return sn === 0 && Buffer.compare(r, Buffer.from(root)) === 0;
  } catch {
    return false;
  }
}

/** Stored recordHash (64 lowercase hex) -> 32-byte leaf. Throws if malformed. */
export function leafFromHex(hex: string): Buffer {
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new TypeError("Merkle leaf must be 64 lowercase hex characters");
  return Buffer.from(hex, "hex");
}
