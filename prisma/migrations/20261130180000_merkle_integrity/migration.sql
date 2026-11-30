-- ===========================================================================
-- MERKLE BATCHING: signed Merkle roots over contiguous ranges of each
-- organisation's record chain (src/lib/merkle).
--
-- Two new tables:
--   merkle_batches  one signed root per sealed range. Strictly append-only
--                   (trigger refuses UPDATE and DELETE); a BEFORE INSERT
--                   trigger also refuses a non-contiguous range, as a
--                   backstop for the MerkleHead lock in sealMerkleBatch.
--   merkle_heads    the per-org serialisation point for sealing.
--                   Forward-only, like chain_heads and audit_heads.
--
-- Also adds AuditAction / AuditTargetType values for sealing, unified
-- verification and inclusion proofs. The new enum values are not USED in
-- this migration (Postgres forbids using a value added in the same
-- transaction).
--
-- Safe on empty tables: CREATEs new tables, indexes, constraints, functions
-- and triggers, and adds enum values. It alters no existing column or row
-- and edits no earlier migration. Existing records are simply "not yet
-- batched" until the first seal.
-- ===========================================================================
-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'MERKLE_BATCH_SEAL';
ALTER TYPE "AuditAction" ADD VALUE 'INTEGRITY_VERIFY';
ALTER TYPE "AuditAction" ADD VALUE 'RECORD_INCLUSION_PROOF';

-- AlterEnum
ALTER TYPE "AuditTargetType" ADD VALUE 'IntegrityReport';

-- CreateTable
CREATE TABLE "merkle_batches" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "batchSeq" INTEGER NOT NULL,
    "fromChainSeq" INTEGER NOT NULL,
    "toChainSeq" INTEGER NOT NULL,
    "leafCount" INTEGER NOT NULL,
    "root" TEXT NOT NULL,
    "signature" BYTEA NOT NULL,
    "signingKeyRef" TEXT NOT NULL,
    "keyVersion" INTEGER NOT NULL,
    "signedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "merkle_batches_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "merkle_heads" (
    "organizationId" UUID NOT NULL,
    "batchCount" INTEGER NOT NULL,
    "sealedThrough" INTEGER NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "merkle_heads_pkey" PRIMARY KEY ("organizationId")
);

-- CreateIndex
CREATE UNIQUE INDEX "merkle_batches_organizationId_batchSeq_key" ON "merkle_batches"("organizationId", "batchSeq");

-- CreateIndex
CREATE UNIQUE INDEX "merkle_batches_organizationId_fromChainSeq_key" ON "merkle_batches"("organizationId", "fromChainSeq");

-- CreateIndex
CREATE UNIQUE INDEX "merkle_batches_organizationId_toChainSeq_key" ON "merkle_batches"("organizationId", "toChainSeq");

-- AddForeignKey
ALTER TABLE "merkle_batches" ADD CONSTRAINT "merkle_batches_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "merkle_heads" ADD CONSTRAINT "merkle_heads_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;


-- ---------------------------------------------------------------------------
-- Shape checks.
--
-- No regex repetition bound above 255 (Postgres caps it); {64} is fine.
-- ---------------------------------------------------------------------------
ALTER TABLE "merkle_batches"
  ADD CONSTRAINT "merkle_batches_batchSeq_positive" CHECK ("batchSeq" >= 1),
  ADD CONSTRAINT "merkle_batches_fromChainSeq_positive" CHECK ("fromChainSeq" >= 1),
  ADD CONSTRAINT "merkle_batches_range_ordered" CHECK ("toChainSeq" >= "fromChainSeq"),
  ADD CONSTRAINT "merkle_batches_leafCount_matches_range" CHECK ("leafCount" = "toChainSeq" - "fromChainSeq" + 1),
  ADD CONSTRAINT "merkle_batches_root_hex" CHECK ("root" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "merkle_batches_keyVersion_positive" CHECK ("keyVersion" >= 1),
  ADD CONSTRAINT "merkle_batches_signature_ed25519" CHECK (octet_length("signature") = 64);

ALTER TABLE "merkle_heads"
  ADD CONSTRAINT "merkle_heads_batchCount_nonnegative" CHECK ("batchCount" >= 0),
  ADD CONSTRAINT "merkle_heads_sealedThrough_nonnegative" CHECK ("sealedThrough" >= 0);

-- ---------------------------------------------------------------------------
-- merkle_batches: strictly append-only. A batch is inserted fully formed
-- (root and signature computed before the INSERT) and never touched again,
-- so there is no write-once carve-out: a signature swap is an UPDATE and is
-- refused.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION merkle_batches_append_only()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'merkle_batches is append-only: % is not permitted (id=%)', TG_OP, OLD.id;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER merkle_batches_append_only_trigger
BEFORE UPDATE OR DELETE ON merkle_batches
FOR EACH ROW EXECUTE FUNCTION merkle_batches_append_only();

-- ---------------------------------------------------------------------------
-- merkle_batches: contiguous ranges. Batch 1 starts at chainSeq 1; batch n
-- starts exactly one past batch n-1's end. Together with the UNIQUE indexes
-- on (org, batchSeq), (org, fromChainSeq) and (org, toChainSeq) this makes
-- an overlapping or gapped range unstorable, even if the MerkleHead lock in
-- sealMerkleBatch were bypassed.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION merkle_batches_contiguous()
RETURNS TRIGGER AS $$
DECLARE
  previous_to INTEGER;
BEGIN
  IF (NEW."batchSeq" = 1) THEN
    IF (NEW."fromChainSeq" <> 1) THEN
      RAISE EXCEPTION 'merkle_batches: batch 1 must start at chainSeq 1 (org=%, from=%)',
        NEW."organizationId", NEW."fromChainSeq";
    END IF;
    RETURN NEW;
  END IF;

  SELECT "toChainSeq" INTO previous_to
  FROM merkle_batches
  WHERE "organizationId" = NEW."organizationId" AND "batchSeq" = NEW."batchSeq" - 1;

  IF (previous_to IS NULL) THEN
    RAISE EXCEPTION 'merkle_batches: batch % has no predecessor (org=%)',
      NEW."batchSeq", NEW."organizationId";
  END IF;
  IF (NEW."fromChainSeq" <> previous_to + 1) THEN
    RAISE EXCEPTION 'merkle_batches: range must start at % (previous batch ends at %), got % (org=%)',
      previous_to + 1, previous_to, NEW."fromChainSeq", NEW."organizationId";
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER merkle_batches_contiguous_trigger
BEFORE INSERT ON merkle_batches
FOR EACH ROW EXECUTE FUNCTION merkle_batches_contiguous();

-- ---------------------------------------------------------------------------
-- merkle_heads: forward-only. Each seal advances batchCount by exactly one
-- and moves sealedThrough strictly forward. No DELETE, no re-pointing.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION merkle_heads_forward_only()
RETURNS TRIGGER AS $$
BEGIN
  IF (TG_OP = 'DELETE') THEN
    RAISE EXCEPTION 'merkle_heads is forward-only: DELETE is not permitted (org=%)', OLD."organizationId";
  END IF;

  IF (NEW."organizationId" IS DISTINCT FROM OLD."organizationId") THEN
    RAISE EXCEPTION 'merkle_heads: organizationId is immutable (org=%)', OLD."organizationId";
  END IF;

  IF (NEW."batchCount" IS DISTINCT FROM OLD."batchCount" + 1) THEN
    RAISE EXCEPTION 'merkle_heads is forward-only: batchCount must advance by exactly 1 (org=%, % -> %)',
      OLD."organizationId", OLD."batchCount", NEW."batchCount";
  END IF;

  IF (NEW."sealedThrough" <= OLD."sealedThrough") THEN
    RAISE EXCEPTION 'merkle_heads is forward-only: sealedThrough must increase (org=%, % -> %)',
      OLD."organizationId", OLD."sealedThrough", NEW."sealedThrough";
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER merkle_heads_forward_only_trigger
BEFORE UPDATE OR DELETE ON merkle_heads
FOR EACH ROW EXECUTE FUNCTION merkle_heads_forward_only();
