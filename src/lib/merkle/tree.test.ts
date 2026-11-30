import { describe, expect, it } from "vitest";

import { merkleLeafHash, merkleNodeHash, sha256 } from "@/lib/crypto";

import {
  inclusionProof,
  leafFromHex,
  merkleRoot,
  splitPoint,
  verifyInclusion,
} from "./tree";

/**
 * Pure Merkle tree properties. No database.
 *
 * Leaves are deterministic 32-byte digests so every run is reproducible.
 */

const leavesOf = (n: number, salt = "leaf"): Buffer[] =>
  Array.from({ length: n }, (_, i) => sha256(`${salt}-${i}`));

/** Independent reference: the RFC 6962 definition written with slices. */
function referenceRoot(leaves: Buffer[]): Buffer {
  if (leaves.length === 1) return merkleLeafHash(leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return merkleNodeHash(referenceRoot(leaves.slice(0, k)), referenceRoot(leaves.slice(k)));
}

/** The flawed Bitcoin-style construction: duplicate the odd last node, no prefixes. */
function bitcoinStyleRoot(leaves: Buffer[]): Buffer {
  let level = leaves.map((l) => sha256(l));
  while (level.length > 1) {
    if (level.length % 2 === 1) level = [...level, level.at(-1)!];
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256(Buffer.concat([level[i]!, level[i + 1]!])));
    level = next;
  }
  return level[0]!;
}

function flipBit(buffer: Uint8Array, bit = 0): Buffer {
  const copy = Buffer.from(buffer);
  copy[bit >> 3]! ^= 1 << (bit & 7);
  return copy;
}

function claim(leaves: Buffer[], index: number) {
  return {
    leaf: leaves[index]!,
    index,
    leafCount: leaves.length,
    proof: inclusionProof(leaves, index),
    root: merkleRoot(leaves),
  };
}

describe("tree construction", () => {
  it("splitPoint is the largest power of two strictly below n", () => {
    expect([2, 3, 4, 5, 8, 9, 16, 17, 1000].map(splitPoint)).toEqual([1, 2, 2, 4, 4, 8, 8, 16, 512]);
    expect(() => splitPoint(1)).toThrow(RangeError);
  });

  it("a one-leaf tree's root is the domain-separated leaf hash, not the leaf", () => {
    const [leaf] = leavesOf(1);
    expect(merkleRoot([leaf!])).toEqual(sha256(Buffer.concat([Buffer.of(0), leaf!])));
    expect(merkleRoot([leaf!])).not.toEqual(leaf);
  });

  it("refuses an empty tree and non-32-byte leaves", () => {
    expect(() => merkleRoot([])).toThrow(RangeError);
    expect(() => merkleRoot([Buffer.alloc(31)])).toThrow(TypeError);
    expect(() => merkleRoot([Buffer.alloc(64)])).toThrow(TypeError);
    expect(() => leafFromHex("ABCD")).toThrow(TypeError);
    expect(() => leafFromHex("A".repeat(64))).toThrow(TypeError); // lowercase only
  });
});

describe("property: n = 1..64", () => {
  for (let n = 1; n <= 64; n++) {
    it(`n=${n}: deterministic root, every proof verifies, every tamper fails`, () => {
      const leaves = leavesOf(n);
      const root = merkleRoot(leaves);

      // Deterministic, and equal to the independent reference definition.
      expect(merkleRoot(leavesOf(n))).toEqual(root);
      expect(referenceRoot(leaves)).toEqual(root);
      // Order matters.
      if (n > 1) expect(merkleRoot([...leaves].reverse())).not.toEqual(root);

      for (let i = 0; i < n; i++) {
        const good = claim(leaves, i);
        expect(verifyInclusion(good)).toBe(true);
        expect(good.proof.length).toBeLessThanOrEqual(Math.ceil(Math.log2(n)));

        // Wrong leaf: another leaf of the same tree, and a fresh value.
        if (n > 1) expect(verifyInclusion({ ...good, leaf: leaves[(i + 1) % n]! })).toBe(false);
        expect(verifyInclusion({ ...good, leaf: sha256("not-a-leaf") })).toBe(false);

        // Wrong index (every other index), out-of-range index, wrong size.
        for (let j = 0; j < n; j++) if (j !== i) expect(verifyInclusion({ ...good, index: j })).toBe(false);
        expect(verifyInclusion({ ...good, index: n })).toBe(false);
        expect(verifyInclusion({ ...good, index: -1 })).toBe(false);
        // A different tree size fails whenever it changes the path shape.
        // (When the shape is identical, the size is bound by the batch
        // SIGNATURE, which covers leafCount, not by the proof itself; this
        // is inherent to RFC 9162 proofs.)
        for (const size of [n + 1, n + 2, n * 2]) {
          if (inclusionProof(leavesOf(size), i).length !== good.proof.length) {
            expect(verifyInclusion({ ...good, leafCount: size })).toBe(false);
          }
        }
        if (n > 1 && i < n - 1) {
          if (inclusionProof(leavesOf(n - 1), i).length !== good.proof.length) {
            expect(verifyInclusion({ ...good, leafCount: n - 1 })).toBe(false);
          }
        }

        // Wrong root.
        expect(verifyInclusion({ ...good, root: flipBit(root) })).toBe(false);
        expect(verifyInclusion({ ...good, root: merkleRoot(leavesOf(n, "other")) })).toBe(false);

        // Altered sibling: each position, first and last bit.
        good.proof.forEach((_, p) => {
          for (const bit of [0, 255]) {
            const proof = good.proof.map((s, q) => (q === p ? flipBit(s, bit) : s));
            expect(verifyInclusion({ ...good, proof })).toBe(false);
          }
        });

        // Truncated and extended proofs.
        if (good.proof.length > 0) expect(verifyInclusion({ ...good, proof: good.proof.slice(0, -1) })).toBe(false);
        expect(verifyInclusion({ ...good, proof: [...good.proof, sha256("extra")] })).toBe(false);
      }
    });
  }
});

describe("property: large n", () => {
  for (const n of [127, 1000, 1025, 4097]) {
    it(`n=${n}: sampled proofs verify, tampered ones fail`, () => {
      const leaves = leavesOf(n);
      const root = merkleRoot(leaves);
      expect(merkleRoot(leaves)).toEqual(root);
      expect(referenceRoot(leaves)).toEqual(root);
      for (const i of [0, 1, n >> 1, n - 2, n - 1, 511, 512].filter((x) => x < n)) {
        const good = claim(leaves, i);
        expect(verifyInclusion(good)).toBe(true);
        expect(verifyInclusion({ ...good, index: (i + 1) % n })).toBe(false);
        expect(verifyInclusion({ ...good, proof: good.proof.map((s, q) => (q === 0 ? flipBit(s) : s)) })).toBe(false);
      }
    });
  }
});

describe("second-preimage resistance", () => {
  it("duplicate-last-leaf: the honest tree's root differs from the padded tree's", () => {
    // The collision exists for every odd n (CVE-2012-2459 shape).
    for (const n of [3, 5, 7, 9, 11, 13, 31, 63]) {
      const leaves = leavesOf(n);
      const padded = [...leaves, leaves.at(-1)!];
      // The attack really works against the naive construction ...
      expect(bitcoinStyleRoot(padded)).toEqual(bitcoinStyleRoot(leaves));
      // ... and does not against this one.
      expect(merkleRoot(padded)).not.toEqual(merkleRoot(leaves));
      // Nor does a proof for the phantom duplicate verify against the honest root.
      const phantom = claim(padded, n);
      expect(verifyInclusion({ ...phantom, root: merkleRoot(leaves) })).toBe(false);
      expect(verifyInclusion({ ...phantom, leafCount: n, root: merkleRoot(leaves) })).toBe(false);
    }
  });

  it("domain separation: an interior node cannot be passed off as a leaf", () => {
    const [a, b, c, d] = leavesOf(4);
    const ab = merkleNodeHash(merkleLeafHash(a!), merkleLeafHash(b!));
    const cd = merkleNodeHash(merkleLeafHash(c!), merkleLeafHash(d!));
    const root4 = merkleRoot([a!, b!, c!, d!]);
    expect(merkleNodeHash(ab, cd)).toEqual(root4);

    // 1. The 2-leaf root presented as a lone leaf whose root is itself.
    expect(verifyInclusion({ leaf: ab, index: 0, leafCount: 1, proof: [], root: ab })).toBe(false);

    // 2. Interior node `ab` claimed as leaf 0 of a 2-leaf tree under root4,
    //    with `cd` as its sibling. Without the 0x00 prefix this would verify.
    expect(verifyInclusion({ leaf: ab, index: 0, leafCount: 2, proof: [cd], root: root4 })).toBe(false);

    // 3. A tree whose LEAVES are the interior nodes has a different root.
    expect(merkleRoot([ab, cd])).not.toEqual(root4);

    // 4. leaf hash != node hash over the same 64 bytes split in two.
    expect(merkleLeafHash(Buffer.concat([a!, b!]))).not.toEqual(merkleNodeHash(a!, b!));

    // 5. And the concatenation of two children can never BE a leaf.
    expect(() => merkleRoot([Buffer.concat([merkleLeafHash(a!), merkleLeafHash(b!)])])).toThrow(TypeError);
  });

  it("verifyInclusion never throws on malformed input", () => {
    const leaves = leavesOf(4);
    const good = claim(leaves, 1);
    expect(verifyInclusion({ ...good, leaf: Buffer.alloc(5) })).toBe(false);
    expect(verifyInclusion({ ...good, root: Buffer.alloc(5) })).toBe(false);
    expect(verifyInclusion({ ...good, proof: [Buffer.alloc(3)] })).toBe(false);
    expect(verifyInclusion({ ...good, leafCount: 0 })).toBe(false);
    expect(verifyInclusion({ ...good, leafCount: Number.NaN })).toBe(false);
    expect(verifyInclusion({ ...good, index: 1.5 })).toBe(false);
  });
});
