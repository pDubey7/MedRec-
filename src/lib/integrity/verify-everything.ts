import {
  verifyAuditChain,
  type AuditChainVerificationReport,
  type BrokenAuditEvent,
} from "@/lib/audit";
import {
  verifyChain,
  type AnchorCheck,
  type BrokenLink,
  type ChainVerificationReport,
} from "@/lib/chain";
import {
  verifyMerkleBatches,
  type MerkleBatchCheck,
  type MerkleVerificationReport,
  type PendingBatch,
} from "@/lib/merkle";

/**
 * One verdict over everything MedRec can check about an organisation:
 *
 *   records  verifyChain       every record hash, link and signature; the
 *                              stored head; the latest chain anchor
 *   audit    verifyAuditChain  every event hash, link and signature; the
 *                              stored head; the latest audit anchor
 *   merkle   verifyMerkleBatches  every batch signature; each root RECOMPUTED
 *                              from the stored recordHash values of its
 *                              range; leafCount vs rows present; contiguous
 *                              ranges; the PENDING_BATCH window
 *
 * PHI-FREE AND DECRYPTION-FREE. Every component reads hashes, signatures,
 * positions and ids only (ciphertext is hashed, never decrypted; there is no
 * KMS unwrap anywhere on this path). The report carries record ids, event
 * ids, audit action names, hashes and counts. It carries no patient id, no
 * clinician id, no record type and no payload. Per-record and per-event
 * lists are deliberately dropped: each component reports its FIRST broken
 * item and the set of failure codes seen.
 *
 * Each component reads in its own REPEATABLE READ snapshot, so under live
 * traffic the three can describe slightly different moments (the audit
 * chain may be a few events longer than the record chain implies). Each is
 * internally consistent.
 */

/** The three guarantees a failure can break. */
export type Guarantee =
  /** Records are unchanged and complete. */
  | "integrity"
  /** The organisation's key, and only it, produced what is stored. */
  | "authenticity"
  /** The trail of who did what, and when, is complete and unaltered. */
  | "traceability";

export const FAILURE_CODE_GUARANTEES = {
  // Record chain
  RECORD_SEQUENCE_GAP: "integrity",
  RECORD_HASH_MISMATCH: "integrity",
  RECORD_BROKEN_LINK: "integrity",
  RECORD_SIGNATURE_MISSING: "authenticity",
  RECORD_WRONG_SIGNING_KEY: "authenticity",
  RECORD_SIGNATURE_INVALID: "authenticity",
  RECORD_CHAIN_HEAD_MISMATCH: "integrity",
  RECORD_ANCHOR_SIGNATURE_INVALID: "authenticity",
  RECORD_ANCHOR_HEAD_MISMATCH: "integrity",
  RECORD_ANCHOR_COUNT_EXCEEDS_CHAIN: "integrity",
  // Audit chain: whatever breaks, what is lost is the trustworthy trail.
  AUDIT_SEQUENCE_GAP: "traceability",
  AUDIT_EVENT_HASH_MISMATCH: "traceability",
  AUDIT_BROKEN_LINK: "traceability",
  AUDIT_SIGNATURE_MISSING: "traceability",
  AUDIT_WRONG_SIGNING_KEY: "traceability",
  AUDIT_SIGNATURE_INVALID: "traceability",
  AUDIT_HEAD_MISMATCH: "traceability",
  AUDIT_ANCHOR_SIGNATURE_INVALID: "traceability",
  AUDIT_ANCHOR_HEAD_MISMATCH: "traceability",
  AUDIT_ANCHOR_COUNT_EXCEEDS_CHAIN: "traceability",
  // Merkle batches
  MERKLE_BATCH_SEQUENCE_GAP: "integrity",
  MERKLE_RANGE_GAP: "integrity",
  MERKLE_RANGE_OVERLAP: "integrity",
  MERKLE_LEAF_COUNT_INCONSISTENT: "integrity",
  MERKLE_LEAF_COUNT_MISMATCH: "integrity",
  MERKLE_ROOT_MISMATCH: "integrity",
  MERKLE_LEAF_HASH_MISMATCH: "integrity",
  MERKLE_SIGNATURE_MISSING: "authenticity",
  MERKLE_WRONG_SIGNING_KEY: "authenticity",
  MERKLE_SIGNATURE_INVALID: "authenticity",
  MERKLE_HEAD_MISMATCH: "integrity",
} as const satisfies Record<string, Guarantee>;

export type FailureCode = keyof typeof FAILURE_CODE_GUARANTEES;
export type Verdict = "VALID" | "INVALID";
export type Component = "records" | "audit" | "merkle";

export interface ComponentFailure {
  component: Component;
  code: FailureCode;
  guarantee: Guarantee;
}

type AnchorSummary = Pick<AnchorCheck, "status" | "count" | "timestamp" | "signatureValid">;

export interface RecordsSection {
  verdict: Verdict;
  length: number;
  storedHeadMatches: boolean;
  anchor: AnchorSummary;
  failureCodes: FailureCode[];
  firstBroken:
    | ({ kind: "RECORD" } & BrokenLink)
    | { kind: "CHAIN_HEAD"; storedHead: ChainVerificationReport["storedHead"]; recomputedHeadHash: string; length: number }
    | ({ kind: "ANCHOR" } & AnchorCheck)
    | null;
}

export interface AuditSection {
  verdict: Verdict;
  length: number;
  storedHeadMatches: boolean;
  anchor: AnchorSummary;
  failureCodes: FailureCode[];
  firstBroken:
    | ({ kind: "EVENT" } & BrokenAuditEvent)
    | { kind: "AUDIT_HEAD"; storedHead: AuditChainVerificationReport["storedHead"]; recomputedHeadHash: string; length: number }
    | ({ kind: "ANCHOR" } & AnchorCheck)
    | null;
}

export interface MerkleSection {
  verdict: Verdict;
  batchCount: number;
  sealedThrough: number;
  storedHeadMatches: boolean;
  /** Records after the last batch. Not a failure; the open window. */
  pending: PendingBatch | null;
  failureCodes: FailureCode[];
  firstBroken:
    | ({ kind: "BATCH" } & MerkleBatchCheck)
    | { kind: "MERKLE_HEAD"; storedHead: MerkleVerificationReport["storedHead"]; batchCount: number; sealedThrough: number }
    | null;
}

export interface IntegrityReport {
  organizationId: string;
  verdict: Verdict;
  verifiedAt: string;
  components: { records: RecordsSection; audit: AuditSection; merkle: MerkleSection };
  /** Every distinct failure seen, with the guarantee it breaks. */
  failures: ComponentFailure[];
  guaranteesBroken: Guarantee[];
  /** The full code -> guarantee table, so a reader can interpret any code. */
  failureCodeGuarantees: typeof FAILURE_CODE_GUARANTEES;
}

const ANCHOR_CODES = {
  SIGNATURE_INVALID: "ANCHOR_SIGNATURE_INVALID",
  HEAD_MISMATCH: "ANCHOR_HEAD_MISMATCH",
  COUNT_EXCEEDS_CHAIN: "ANCHOR_COUNT_EXCEEDS_CHAIN",
} as const;

function anchorSummary(anchor: AnchorCheck): AnchorSummary {
  return {
    status: anchor.status,
    count: anchor.count,
    timestamp: anchor.timestamp,
    signatureValid: anchor.signatureValid,
  };
}

function anchorFailed(anchor: AnchorCheck): anchor is AnchorCheck & { status: keyof typeof ANCHOR_CODES } {
  return anchor.status !== "VALID" && anchor.status !== "NONE";
}

function unique<T>(values: T[]): T[] {
  return [...new Set(values)];
}

export function recordsSection(report: ChainVerificationReport): RecordsSection {
  const codes: FailureCode[] = report.records.flatMap((r) =>
    r.failures.map((f) => (f === "RECORD_HASH_MISMATCH" ? f : (`RECORD_${f}` as FailureCode))),
  );
  if (!report.storedHeadMatches) codes.push("RECORD_CHAIN_HEAD_MISMATCH");
  if (anchorFailed(report.anchor)) codes.push(`RECORD_${ANCHOR_CODES[report.anchor.status]}`);

  const firstBroken: RecordsSection["firstBroken"] = report.firstBrokenLink
    ? { kind: "RECORD", ...report.firstBrokenLink }
    : !report.storedHeadMatches
      ? {
          kind: "CHAIN_HEAD",
          storedHead: report.storedHead,
          recomputedHeadHash: report.recomputedHeadHash,
          length: report.length,
        }
      : anchorFailed(report.anchor)
        ? { kind: "ANCHOR", ...report.anchor }
        : null;

  return {
    verdict: report.valid ? "VALID" : "INVALID",
    length: report.length,
    storedHeadMatches: report.storedHeadMatches,
    anchor: anchorSummary(report.anchor),
    failureCodes: unique(codes),
    firstBroken,
  };
}

export function auditSection(report: AuditChainVerificationReport): AuditSection {
  const codes: FailureCode[] = report.events.flatMap((e) =>
    e.failures.map((f) => `AUDIT_${f}` as FailureCode),
  );
  if (!report.storedHeadMatches) codes.push("AUDIT_HEAD_MISMATCH");
  if (anchorFailed(report.anchor)) codes.push(`AUDIT_${ANCHOR_CODES[report.anchor.status]}`);

  const firstBroken: AuditSection["firstBroken"] = report.firstBrokenEvent
    ? { kind: "EVENT", ...report.firstBrokenEvent }
    : !report.storedHeadMatches
      ? {
          kind: "AUDIT_HEAD",
          storedHead: report.storedHead,
          recomputedHeadHash: report.recomputedHeadHash,
          length: report.length,
        }
      : anchorFailed(report.anchor)
        ? { kind: "ANCHOR", ...report.anchor }
        : null;

  return {
    verdict: report.valid ? "VALID" : "INVALID",
    length: report.length,
    storedHeadMatches: report.storedHeadMatches,
    anchor: anchorSummary(report.anchor),
    failureCodes: unique(codes),
    firstBroken,
  };
}

export function merkleSection(report: MerkleVerificationReport): MerkleSection {
  const codes: FailureCode[] = report.batches.flatMap((b) =>
    b.failures.map((f) => `MERKLE_${f}` as FailureCode),
  );
  if (!report.storedHeadMatches) codes.push("MERKLE_HEAD_MISMATCH");

  const firstBroken: MerkleSection["firstBroken"] = report.firstBrokenBatch
    ? { kind: "BATCH", ...report.firstBrokenBatch }
    : !report.storedHeadMatches
      ? {
          kind: "MERKLE_HEAD",
          storedHead: report.storedHead,
          batchCount: report.batchCount,
          sealedThrough: report.sealedThrough,
        }
      : null;

  return {
    verdict: report.valid ? "VALID" : "INVALID",
    batchCount: report.batchCount,
    sealedThrough: report.sealedThrough,
    storedHeadMatches: report.storedHeadMatches,
    pending: report.pending,
    failureCodes: unique(codes),
    firstBroken,
  };
}

export async function verifyEverything(organizationId: string): Promise<IntegrityReport> {
  const [chain, audit, merkle] = await Promise.all([
    verifyChain(organizationId),
    verifyAuditChain(organizationId),
    verifyMerkleBatches(organizationId),
  ]);

  const components = {
    records: recordsSection(chain),
    audit: auditSection(audit),
    merkle: merkleSection(merkle),
  };

  const failures: ComponentFailure[] = (Object.keys(components) as Component[]).flatMap(
    (component) =>
      components[component].failureCodes.map((code) => ({
        component,
        code,
        guarantee: FAILURE_CODE_GUARANTEES[code],
      })),
  );

  const verdict: Verdict =
    components.records.verdict === "VALID" &&
    components.audit.verdict === "VALID" &&
    components.merkle.verdict === "VALID"
      ? "VALID"
      : "INVALID";

  return {
    organizationId,
    verdict,
    verifiedAt: new Date().toISOString(),
    components,
    failures,
    guaranteesBroken: unique(failures.map((f) => f.guarantee)),
    failureCodeGuarantees: FAILURE_CODE_GUARANTEES,
  };
}
