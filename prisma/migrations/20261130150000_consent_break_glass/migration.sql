-- ===========================================================================
-- CONSENT AND BREAK-GLASS: event-sourced, append-only access grants.
--
-- Four new tables. A grant is one immutable row; ending it early is one
-- immutable revocation row (UNIQUE per grant). Whether a grant is ACTIVE is
-- decided at request time from its window and the existence of a
-- revocation: there is no status column and no expiry job, so there is
-- nothing to UPDATE. Triggers below refuse every UPDATE and DELETE, as for
-- medical_records and the audit tables; TRUNCATE by the table owner remains
-- the only deletion path.
--
-- Also adds AuditAction / AuditTargetType values for the new routes. The new
-- enum values are not USED in this migration (Postgres forbids using a value
-- added in the same transaction).
--
-- Safe on empty tables: CREATEs new types, tables, indexes, constraints,
-- functions and triggers, and adds enum values. It alters no existing
-- column or row and edits no earlier migration.
-- ===========================================================================

-- CreateEnum
CREATE TYPE "ConsentPurpose" AS ENUM ('TREATMENT', 'PAYMENT', 'OPERATIONS');

-- CreateEnum
CREATE TYPE "BreakGlassReason" AS ENUM ('PATIENT_UNCONSCIOUS', 'LIFE_THREATENING_EMERGENCY', 'PATIENT_UNABLE_TO_CONSENT', 'TREATING_TEAM_UNREACHABLE', 'OTHER');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditAction" ADD VALUE 'REAUTHENTICATE';
ALTER TYPE "AuditAction" ADD VALUE 'CONSENT_GRANT';
ALTER TYPE "AuditAction" ADD VALUE 'CONSENT_REVOKE';
ALTER TYPE "AuditAction" ADD VALUE 'CONSENT_LIST';
ALTER TYPE "AuditAction" ADD VALUE 'BREAK_GLASS_GRANT';
ALTER TYPE "AuditAction" ADD VALUE 'BREAK_GLASS_REVOKE';
ALTER TYPE "AuditAction" ADD VALUE 'BREAK_GLASS_LIST';

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AuditTargetType" ADD VALUE 'Consent';
ALTER TYPE "AuditTargetType" ADD VALUE 'BreakGlassGrant';

-- CreateTable
CREATE TABLE "consent_grants" (
    "id" UUID NOT NULL,
    "patientId" UUID NOT NULL,
    "granteeUserId" UUID,
    "granteeOrganizationId" UUID,
    "purposes" "ConsentPurpose"[],
    "recordTypes" "RecordType"[],
    "validFrom" TIMESTAMP(3) NOT NULL,
    "validUntil" TIMESTAMP(3) NOT NULL,
    "grantedBy" UUID NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "consent_grants_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "consent_revocations" (
    "id" UUID NOT NULL,
    "consentId" UUID NOT NULL,
    "revokedBy" UUID NOT NULL,
    "revokedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "consent_revocations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "break_glass_grants" (
    "id" UUID NOT NULL,
    "doctorId" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "patientId" UUID NOT NULL,
    "reasonCategory" "BreakGlassReason" NOT NULL,
    "justificationCiphertext" BYTEA NOT NULL,
    "justificationWrappedDek" BYTEA NOT NULL,
    "justificationIv" BYTEA NOT NULL,
    "justificationAuthTag" BYTEA NOT NULL,
    "justificationHash" TEXT NOT NULL,
    "reauthenticatedAt" TIMESTAMP(3) NOT NULL,
    "grantedAt" TIMESTAMP(3) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "break_glass_grants_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "break_glass_revocations" (
    "id" UUID NOT NULL,
    "grantId" UUID NOT NULL,
    "revokedBy" UUID NOT NULL,
    "revokedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "break_glass_revocations_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "consent_grants_patientId_granteeUserId_idx" ON "consent_grants"("patientId", "granteeUserId");

-- CreateIndex
CREATE INDEX "consent_grants_patientId_granteeOrganizationId_idx" ON "consent_grants"("patientId", "granteeOrganizationId");

-- CreateIndex
CREATE UNIQUE INDEX "consent_revocations_consentId_key" ON "consent_revocations"("consentId");

-- CreateIndex
CREATE INDEX "break_glass_grants_doctorId_patientId_idx" ON "break_glass_grants"("doctorId", "patientId");

-- CreateIndex
CREATE INDEX "break_glass_grants_organizationId_grantedAt_idx" ON "break_glass_grants"("organizationId", "grantedAt");

-- CreateIndex
CREATE UNIQUE INDEX "break_glass_revocations_grantId_key" ON "break_glass_revocations"("grantId");

-- AddForeignKey
ALTER TABLE "consent_grants" ADD CONSTRAINT "consent_grants_patientId_fkey" FOREIGN KEY ("patientId") REFERENCES "patient_profiles"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "consent_grants" ADD CONSTRAINT "consent_grants_granteeUserId_fkey" FOREIGN KEY ("granteeUserId") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "consent_grants" ADD CONSTRAINT "consent_grants_granteeOrganizationId_fkey" FOREIGN KEY ("granteeOrganizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "consent_revocations" ADD CONSTRAINT "consent_revocations_consentId_fkey" FOREIGN KEY ("consentId") REFERENCES "consent_grants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "break_glass_grants" ADD CONSTRAINT "break_glass_grants_doctorId_fkey" FOREIGN KEY ("doctorId") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "break_glass_grants" ADD CONSTRAINT "break_glass_grants_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "break_glass_grants" ADD CONSTRAINT "break_glass_grants_patientId_fkey" FOREIGN KEY ("patientId") REFERENCES "patient_profiles"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "break_glass_revocations" ADD CONSTRAINT "break_glass_revocations_grantId_fkey" FOREIGN KEY ("grantId") REFERENCES "break_glass_grants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------
-- Shape constraints. Arrays are NOT NULL, non-empty and NULL-free (a CHECK on
-- a NULL array would otherwise pass). Exactly one grantee.
-- ---------------------------------------------------------------------------
ALTER TABLE "consent_grants"
  ADD CONSTRAINT "consent_grants_one_grantee"
    CHECK (num_nonnulls("granteeUserId", "granteeOrganizationId") = 1),
  ADD CONSTRAINT "consent_grants_purposes_nonempty"
    CHECK ("purposes" IS NOT NULL AND cardinality("purposes") >= 1 AND array_position("purposes", NULL) IS NULL),
  ADD CONSTRAINT "consent_grants_recordTypes_nonempty"
    CHECK ("recordTypes" IS NOT NULL AND cardinality("recordTypes") >= 1 AND array_position("recordTypes", NULL) IS NULL),
  ADD CONSTRAINT "consent_grants_window_ordered"
    CHECK ("validUntil" > "validFrom");

-- Lifetime is fixed and short: at most 30 minutes, and the re-authentication
-- that unlocked it is at most 5 minutes older than the grant.
ALTER TABLE "break_glass_grants"
  ADD CONSTRAINT "break_glass_grants_lifetime_bounded"
    CHECK ("expiresAt" > "grantedAt" AND "expiresAt" <= "grantedAt" + interval '30 minutes'),
  ADD CONSTRAINT "break_glass_grants_reauth_fresh"
    CHECK ("reauthenticatedAt" <= "grantedAt" AND "reauthenticatedAt" >= "grantedAt" - interval '5 minutes'),
  ADD CONSTRAINT "break_glass_grants_justificationHash_hex"
    CHECK ("justificationHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "break_glass_grants_iv_len"
    CHECK (octet_length("justificationIv") = 12),
  ADD CONSTRAINT "break_glass_grants_authTag_len"
    CHECK (octet_length("justificationAuthTag") = 16),
  ADD CONSTRAINT "break_glass_grants_ciphertext_nonempty"
    CHECK (octet_length("justificationCiphertext") > 0 AND octet_length("justificationWrappedDek") > 0);

-- ---------------------------------------------------------------------------
-- Append-only: every UPDATE and every DELETE is refused, by raw SQL too.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION access_grants_append_only()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION '% is append-only: % is not permitted (id=%)', TG_TABLE_NAME, TG_OP, OLD.id;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER consent_grants_append_only_trigger
BEFORE UPDATE OR DELETE ON consent_grants
FOR EACH ROW EXECUTE FUNCTION access_grants_append_only();

CREATE TRIGGER consent_revocations_append_only_trigger
BEFORE UPDATE OR DELETE ON consent_revocations
FOR EACH ROW EXECUTE FUNCTION access_grants_append_only();

CREATE TRIGGER break_glass_grants_append_only_trigger
BEFORE UPDATE OR DELETE ON break_glass_grants
FOR EACH ROW EXECUTE FUNCTION access_grants_append_only();

CREATE TRIGGER break_glass_revocations_append_only_trigger
BEFORE UPDATE OR DELETE ON break_glass_revocations
FOR EACH ROW EXECUTE FUNCTION access_grants_append_only();
