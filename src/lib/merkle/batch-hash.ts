import { hashObject } from "@/lib/crypto";

/**
 * What a MerkleBatch signature covers.
 *
 * The specified fields { organizationId, batchSeq, fromChainSeq, toChainSeq,
 * leafCount, root, key } plus a `domain` string, as every other signed
 * preimage in MedRec carries, so a batch signature can never be presented as
 * a record, audit-event or anchor signature made by the same org key.
 *
 * Binding the range and leafCount means a batch cannot be replayed onto a
 * different range, and binding batchSeq means batches cannot be reordered.
 * `signedAt` is deliberately NOT signed (it is not in the specified field
 * set); it is informational.
 *
 * Canonical object through canonicalize() (hashObject), never a joined
 * string. Changing this preimage breaks every stored batch signature.
 */

export const MERKLE_BATCH_HASH_DOMAIN = "medrec.merkle-batch.v1";

export interface MerkleBatchHashInput {
  organizationId: string;
  batchSeq: number;
  fromChainSeq: number;
  toChainSeq: number;
  leafCount: number;
  /** Hex Merkle root. */
  root: string;
  signingKeyRef: string;
  keyVersion: number;
}

export function merkleBatchHashPreimage(
  input: MerkleBatchHashInput,
): Record<string, unknown> {
  return {
    domain: MERKLE_BATCH_HASH_DOMAIN,
    organizationId: input.organizationId,
    batchSeq: input.batchSeq,
    fromChainSeq: input.fromChainSeq,
    toChainSeq: input.toChainSeq,
    leafCount: input.leafCount,
    root: input.root,
    key: { ref: input.signingKeyRef, version: input.keyVersion },
  };
}

/** The 32-byte digest the org key signs. */
export function computeMerkleBatchHash(input: MerkleBatchHashInput): Buffer {
  return hashObject(merkleBatchHashPreimage(input));
}
