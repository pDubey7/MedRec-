/**
 * Unified integrity: one PHI-free verdict over the record chain, the audit
 * chain and the Merkle batches (verifyEverything), the scheduled job that
 * keeps anchors and batches current (runIntegrityJob), and the external
 * anchor boundary (only a hash and a count may cross it).
 */
import { sealMerkleBatch } from "@/lib/merkle";

import { runIntegrityJob } from "./job";
import { verifyEverything } from "./verify-everything";

export {
  anchorDigest,
  ExternalAnchorInputError,
  NoopExternalAnchor,
  publishCheckpoint,
  type AnchorDigest,
  type ExternalAnchor,
  type ExternalAnchorReceipt,
} from "./external-anchor";
export { runIntegrityJob, type JobResult, type OrgJobResult, type StepOutcome } from "./job";
export {
  auditSection,
  FAILURE_CODE_GUARANTEES,
  merkleSection,
  recordsSection,
  verifyEverything,
  type Component,
  type ComponentFailure,
  type FailureCode,
  type Guarantee,
  type IntegrityReport,
  type Verdict,
} from "./verify-everything";

export const IntegrityService = {
  verifyEverything,
  sealMerkleBatch,
  runIntegrityJob,
} as const;
