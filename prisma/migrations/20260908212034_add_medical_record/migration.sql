-- CreateEnum
CREATE TYPE "RecordType" AS ENUM ('CONSULTATION_NOTE', 'DIAGNOSIS', 'PRESCRIPTION', 'LAB_RESULT', 'DISCHARGE_SUMMARY');

-- CreateTable
CREATE TABLE "medical_records" (
    "id" UUID NOT NULL,
    "patientId" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "doctorId" UUID NOT NULL,
    "version" INTEGER NOT NULL,
    "recordType" "RecordType" NOT NULL,
    "encryptedPayload" BYTEA NOT NULL,
    "wrappedDek" BYTEA NOT NULL,
    "iv" BYTEA NOT NULL,
    "authTag" BYTEA NOT NULL,
    "contentHash" TEXT NOT NULL,
    "previousHash" TEXT,
    "signature" BYTEA,
    "signingKeyRef" TEXT,
    "previousVersionId" UUID,
    "timestamp" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdBy" UUID NOT NULL,

    CONSTRAINT "medical_records_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "medical_records_patientId_timestamp_idx" ON "medical_records"("patientId", "timestamp");

-- CreateIndex
CREATE INDEX "medical_records_organizationId_idx" ON "medical_records"("organizationId");

-- CreateIndex
CREATE INDEX "medical_records_doctorId_idx" ON "medical_records"("doctorId");

-- CreateIndex
CREATE INDEX "medical_records_patientId_recordType_idx" ON "medical_records"("patientId", "recordType");

-- CreateIndex
CREATE UNIQUE INDEX "medical_records_previousVersionId_key" ON "medical_records"("previousVersionId");

-- AddForeignKey
ALTER TABLE "medical_records" ADD CONSTRAINT "medical_records_patientId_fkey" FOREIGN KEY ("patientId") REFERENCES "patient_profiles"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "medical_records" ADD CONSTRAINT "medical_records_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "medical_records" ADD CONSTRAINT "medical_records_doctorId_fkey" FOREIGN KEY ("doctorId") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "medical_records" ADD CONSTRAINT "medical_records_createdBy_fkey" FOREIGN KEY ("createdBy") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "medical_records" ADD CONSTRAINT "medical_records_previousVersionId_fkey" FOREIGN KEY ("previousVersionId") REFERENCES "medical_records"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------
-- APPEND-ONLY ENFORCEMENT (project invariant 7)
--
-- The service layer exposes no update path, but "discouraged" is not the bar:
-- in-place clinical update must be UNEXPRESSIBLE. This trigger makes it so at
-- the storage layer, where even raw SQL and a compromised ORM call cannot get
-- around it.
--
-- Rules:
--   * DELETE is always refused.
--   * UPDATE is refused if it touches ANY clinical, identity, crypto or
--     version column.
--   * The three columns reserved for prompt 4 -- previous_hash, signature,
--     signing_key_ref -- may be set exactly once, NULL -> value. They are
--     attestations computed after the row lands, never clinical content, and
--     making them write-once means a signature can be applied but never
--     silently swapped.
--
-- Note on error codes: these RAISE without an explicit ERRCODE, so they surface
-- as P0001 (raise_exception). A 23xxx code such as restrict_violation gets
-- remapped by Prisma to "foreign key constraint violated", which hides the real
-- reason from callers and from tests.
--
-- Deliberately NOT covered: TRUNCATE. It is a table-owner privilege, so the
-- application role can never invoke it; it remains available to a DBA for
-- lawful retention/erasure. Tests use it to reset between runs.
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

DROP TRIGGER IF EXISTS medical_records_append_only_trigger ON medical_records;
CREATE TRIGGER medical_records_append_only_trigger
BEFORE UPDATE OR DELETE ON medical_records
FOR EACH ROW EXECUTE FUNCTION medical_records_append_only();
