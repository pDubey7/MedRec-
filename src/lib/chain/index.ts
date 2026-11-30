/**
 * Tamper-evidence: per-record signatures, a per-organisation hash chain, and
 * signed chain-head anchors.
 *
 * Write side: `appendSignedRecord` is the only way a MedicalRecord row is
 * created. It hashes, links and signs before the INSERT, in one transaction.
 * `signChainHead` checkpoints the head under the org key.
 *
 * Read side: `verifyRecordSignature` and `verifyChain` need only public
 * material and never decrypt.
 *
 * All cryptography goes through lib/crypto (canonicalize/hashObject, sign,
 * verify, KMS getPublicKey). Nothing here touches key material.
 */
export {
  appendSignedRecord,
  type RecordAuditContext,
  type UnchainedRecord,
} from "./append";
export { signChainHead, signChainHeadIfAdvanced } from "./anchor";
export { ChainError } from "./head";
export {
  anchorHashPreimage,
  computeAnchorHash,
  computeRecordHash,
  computeRecordHashHex,
  GENESIS_HASH,
  recordHashPreimage,
  type AnchorHashInput,
  type RecordHashInput,
} from "./record-hash";
export {
  CHAIN_RECORD_SELECT,
  verifyChain,
  verifyRecordSignature,
  verifyStoredRecordSignature,
  type AnchorCheck,
  type AnchorStatus,
  type BrokenLink,
  type ChainRecordRow,
  type ChainVerificationReport,
  type RecordCheck,
  type RecordFailure,
} from "./verify";
