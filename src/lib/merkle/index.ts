/**
 * Merkle batching over each organisation's record chain.
 *
 * Write side: `sealMerkleBatch` signs one Merkle root over every record not
 * yet in a batch, fail-closed and audited (see seal.ts for the lock order).
 *
 * Read side: `verifyMerkleBatches` (structured report, first broken batch,
 * PENDING_BATCH window) and `getInclusionProof` (hashes only).
 *
 * Tree arithmetic is in tree.ts; every hash goes through lib/crypto
 * (`merkleLeafHash`, `merkleNodeHash`, `hashObject`). Nothing here decrypts
 * or touches key material: signing is a KMS call by key reference.
 *
 * There is deliberately no update or delete function. Batches are refused
 * UPDATE/DELETE by a trigger.
 */
export {
  computeMerkleBatchHash,
  merkleBatchHashPreimage,
  MERKLE_BATCH_HASH_DOMAIN,
  type MerkleBatchHashInput,
} from "./batch-hash";
export {
  getInclusionProof,
  type InclusionProofResult,
  type RecordInclusionProof,
} from "./proof";
export {
  lockMerkleHead,
  MerkleError,
  sealMerkleBatch,
  type SealOptions,
  type SealResult,
} from "./seal";
export {
  inclusionProof,
  leafFromHex,
  merkleRoot,
  MERKLE_LEAF_BYTES,
  splitPoint,
  verifyInclusion,
  type InclusionClaim,
} from "./tree";
export {
  checkBatchSignature,
  checkMerkleBatches,
  verifyMerkleBatches,
  type MerkleBatchCheck,
  type MerkleBatchRow,
  type MerkleFailure,
  type MerkleVerificationReport,
  type PendingBatch,
} from "./verify";
