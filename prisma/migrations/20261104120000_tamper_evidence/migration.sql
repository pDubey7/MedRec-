-- ===========================================================================
-- TAMPER-EVIDENCE: per-record signatures, a per-org hash chain, signed anchors.
--
-- Design (see src/lib/chain): every record is hashed, linked and signed BEFORE
-- it is inserted, in the same transaction that locks the org's chain head.
-- "Unsigned" and "unchained" are therefore not states a row can be in, and
-- this migration makes that a storage-level fact with NOT NULL + CHECK.
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- 0. Refuse to run over legacy rows.
--
-- Rows written before this migration have no signature and no chain link.
-- They cannot be back-signed honestly (signing them now would vouch for data
-- this system never attested at write time), and leaving them NULL would
-- reintroduce the "unsigned" state. In development the fix is TRUNCATE.
-- ---------------------------------------------------------------------------
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM "medical_records") THEN
    RAISE EXCEPTION
      'tamper_evidence migration: medical_records is not empty. Pre-chain rows cannot be signed retroactively; TRUNCATE medical_records (dev) or plan a re-attestation before migrating.';
  END IF;
END $$;

-- ---------------------------------------------------------------------------
-- 1. Columns. The three prompt-3 reserved columns become NOT NULL.
-- ---------------------------------------------------------------------------
ALTER TABLE "medical_records" ADD COLUMN     "chainSeq" INTEGER NOT NULL,
ADD COLUMN     "keyVersion" INTEGER NOT NULL,
ADD COLUMN     "recordHash" TEXT NOT NULL,
ALTER COLUMN "previousHash" SET NOT NULL,
ALTER COLUMN "signature" SET NOT NULL,
ALTER COLUMN "signingKeyRef" SET NOT NULL;

ALTER TABLE "organizations" ADD COLUMN     "signingKeyVersion" INTEGER NOT NULL DEFAULT 1;

-- Shape checks. Cheap, and they turn a whole class of garbage writes into
-- loud errors instead of rows the verifier later has to explain.
ALTER TABLE "medical_records"
  ADD CONSTRAINT "medical_records_chainSeq_positive" CHECK ("chainSeq" >= 1),
  ADD CONSTRAINT "medical_records_keyVersion_positive" CHECK ("keyVersion" >= 1),
  ADD CONSTRAINT "medical_records_recordHash_hex" CHECK ("recordHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "medical_records_previousHash_hex" CHECK ("previousHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "medical_records_signature_ed25519" CHECK (octet_length("signature") = 64);

-- ---------------------------------------------------------------------------
-- 2. Chain head and signed anchors.
-- ---------------------------------------------------------------------------
CREATE TABLE "chain_heads" (
    "organizationId" UUID NOT NULL,
    "headHash" TEXT NOT NULL,
    "count" INTEGER NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "chain_heads_pkey" PRIMARY KEY ("organizationId"),
    CONSTRAINT "chain_heads_headHash_hex" CHECK ("headHash" ~ '^[0-9a-f]{64}$'),
    CONSTRAINT "chain_heads_count_nonnegative" CHECK ("count" >= 0)
);

CREATE TABLE "signed_anchors" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "headHash" TEXT NOT NULL,
    "count" INTEGER NOT NULL,
    "signature" BYTEA NOT NULL,
    "signingKeyRef" TEXT NOT NULL,
    "keyVersion" INTEGER NOT NULL,
    "timestamp" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "signed_anchors_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "signed_anchors_headHash_hex" CHECK ("headHash" ~ '^[0-9a-f]{64}$'),
    CONSTRAINT "signed_anchors_count_nonnegative" CHECK ("count" >= 0),
    CONSTRAINT "signed_anchors_signature_ed25519" CHECK (octet_length("signature") = 64)
);

CREATE INDEX "signed_anchors_organizationId_count_idx" ON "signed_anchors"("organizationId", "count");

-- No fork: one record per chain position, one successor per predecessor hash.
-- Backstop for the FOR UPDATE lock in appendSignedRecord, not a substitute.
CREATE UNIQUE INDEX "medical_records_organizationId_chainSeq_key" ON "medical_records"("organizationId", "chainSeq");
CREATE UNIQUE INDEX "medical_records_organizationId_previousHash_key" ON "medical_records"("organizationId", "previousHash");

ALTER TABLE "chain_heads" ADD CONSTRAINT "chain_heads_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "signed_anchors" ADD CONSTRAINT "signed_anchors_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------
-- 3. medical_records append-only trigger: extend the immutable column list.
--
-- Identical to the prompt-3 function except that the three new chain columns
-- (chainSeq, recordHash, keyVersion) join the immutable set. Nothing is
-- removed. The write-once branches for previousHash / signature /
-- signingKeyRef are kept verbatim; since those columns are now NOT NULL,
-- OLD is never NULL and every change to them is refused.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION medical_records_append_only()
RETURNS TRIGGER AS $$
BEGIN
  IF (TG_OP = 'DELETE') THEN
    RAISE EXCEPTION
      'medical_records is append-only: DELETE is not permitted (id=%)', OLD.id;
  END IF;

  -- Immutable: identity, routing, clinical payload, crypto material, chain.
  IF ( NEW.id                  IS DISTINCT FROM OLD.id
    OR NEW."patientId"          IS DISTINCT FROM OLD."patientId"
    OR NEW."organizationId"     IS DISTINCT FROM OLD."organizationId"
    OR NEW."doctorId"           IS DISTINCT FROM OLD."doctorId"
    OR NEW.version             IS DISTINCT FROM OLD.version
    OR NEW."recordType"         IS DISTINCT FROM OLD."recordType"
    OR NEW."encryptedPayload"   IS DISTINCT FROM OLD."encryptedPayload"
    OR NEW."wrappedDek"         IS DISTINCT FROM OLD."wrappedDek"
    OR NEW.iv                  IS DISTINCT FROM OLD.iv
    OR NEW."authTag"            IS DISTINCT FROM OLD."authTag"
    OR NEW."contentHash"        IS DISTINCT FROM OLD."contentHash"
    OR NEW."previousVersionId" IS DISTINCT FROM OLD."previousVersionId"
    OR NEW."timestamp"           IS DISTINCT FROM OLD."timestamp"
    OR NEW."createdBy"          IS DISTINCT FROM OLD."createdBy"
    OR NEW."chainSeq"           IS DISTINCT FROM OLD."chainSeq"
    OR NEW."recordHash"         IS DISTINCT FROM OLD."recordHash"
    OR NEW."keyVersion"         IS DISTINCT FROM OLD."keyVersion"
  ) THEN
    RAISE EXCEPTION
      'medical_records is append-only: clinical and identity columns are immutable (id=%). Create a new version instead.', OLD.id;
  END IF;

  -- Write-once reserved attestation columns.
  IF (OLD."previousHash" IS NOT NULL AND NEW."previousHash" IS DISTINCT FROM OLD."previousHash") THEN
    RAISE EXCEPTION '"previousHash" is write-once (id=%)', OLD.id;
  END IF;
  IF (OLD.signature IS NOT NULL AND NEW.signature IS DISTINCT FROM OLD.signature) THEN
    RAISE EXCEPTION 'signature is write-once (id=%)', OLD.id;
  END IF;
  IF (OLD."signingKeyRef" IS NOT NULL AND NEW."signingKeyRef" IS DISTINCT FROM OLD."signingKeyRef") THEN
    RAISE EXCEPTION '"signingKeyRef" is write-once (id=%)', OLD.id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- The trigger itself already exists and points at this function by name.
-- Re-created anyway so this migration is self-sufficient if the prompt-3
-- trigger was ever applied out of band.
DROP TRIGGER IF EXISTS medical_records_append_only_trigger ON medical_records;
CREATE TRIGGER medical_records_append_only_trigger
BEFORE UPDATE OR DELETE ON medical_records
FOR EACH ROW EXECUTE FUNCTION medical_records_append_only();

-- ---------------------------------------------------------------------------
-- 4. chain_heads: forward-only.
--
-- The head is the one row in this design that legitimately changes. It may
-- only ever advance by exactly one position per update, and may not be
-- deleted or re-pointed at another organisation. This does not make the head
-- trustworthy (an owner can disable triggers; the signed anchor is what
-- defends against that) but it stops an application bug from rewinding it.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chain_heads_forward_only()
RETURNS TRIGGER AS $$
BEGIN
  IF (TG_OP = 'DELETE') THEN
    RAISE EXCEPTION 'chain_heads is forward-only: DELETE is not permitted (org=%)', OLD."organizationId";
  END IF;

  IF (NEW."organizationId" IS DISTINCT FROM OLD."organizationId") THEN
    RAISE EXCEPTION 'chain_heads: organizationId is immutable (org=%)', OLD."organizationId";
  END IF;

  IF (NEW."count" IS DISTINCT FROM OLD."count" + 1) THEN
    RAISE EXCEPTION 'chain_heads is forward-only: count must advance by exactly 1 (org=%, % -> %)',
      OLD."organizationId", OLD."count", NEW."count";
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER chain_heads_forward_only_trigger
BEFORE UPDATE OR DELETE ON chain_heads
FOR EACH ROW EXECUTE FUNCTION chain_heads_forward_only();

-- ---------------------------------------------------------------------------
-- 5. signed_anchors: strictly append-only. No write-once carve-out at all -
-- an anchor is inserted fully formed and never touched again.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION signed_anchors_append_only()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'signed_anchors is append-only: % is not permitted (id=%)', TG_OP, OLD.id;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER signed_anchors_append_only_trigger
BEFORE UPDATE OR DELETE ON signed_anchors
FOR EACH ROW EXECUTE FUNCTION signed_anchors_append_only();
