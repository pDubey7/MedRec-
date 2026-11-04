-- ===========================================================================
-- AUDIT LOG: signed, hash-chained, PHI-free audit events.
--
-- Mirrors the record chain (20261104120000_tamper_evidence): events are
-- hashed, linked and signed by the org key BEFORE insert, in one transaction
-- holding the org's audit_heads row lock (src/lib/audit/append.ts). The
-- storage layer makes "unsigned" and "unchained" impossible with NOT NULL +
-- CHECK, forks impossible with two UNIQUE indexes, and edits refused with
-- triggers.
--
-- Safe on empty tables: this migration only CREATEs new types, tables,
-- indexes, constraints, functions and triggers. It touches no existing table
-- and edits no earlier migration.
-- ===========================================================================

-- CreateEnum
CREATE TYPE "AuditAction" AS ENUM ('LOGIN', 'LOGIN_MFA', 'LOGOUT', 'MFA_ENROLL', 'MFA_ACTIVATE', 'SESSION_READ', 'PATIENT_PROFILE_READ', 'RECORD_READ', 'RECORD_LIST', 'RECORD_CREATE', 'RECORD_AMEND', 'RECORD_VERSIONS_LIST', 'RECORD_SIGNATURE_VERIFY', 'RECORD_CHAIN_VERIFY', 'RECORD_CHAIN_ANCHOR_SIGN', 'AUDIT_CHAIN_VERIFY', 'AUDIT_LOG_LIST', 'AUDIT_ANCHOR_SIGN');

-- CreateEnum
CREATE TYPE "AuditResult" AS ENUM ('ALLOW', 'DENY', 'SUCCESS', 'FAILURE');

-- CreateEnum
CREATE TYPE "AuditActorRole" AS ENUM ('PATIENT', 'DOCTOR', 'NURSE', 'LAB_TECH', 'HOSPITAL_ADMIN', 'RESEARCHER', 'SYSTEM', 'ANONYMOUS');

-- CreateEnum
CREATE TYPE "AuditTargetType" AS ENUM ('MedicalRecord', 'PatientProfile', 'LabResult', 'Organization', 'User', 'AuditLog', 'ResearchDataset', 'RecordChain');

-- CreateEnum
CREATE TYPE "AuditPurpose" AS ENUM ('TREATMENT', 'PAYMENT', 'OPERATIONS', 'RESEARCH', 'PATIENT_ACCESS', 'EMERGENCY');

-- CreateTable
CREATE TABLE "audit_events" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "seq" INTEGER NOT NULL,
    "actorUserId" UUID,
    "actorRole" "AuditActorRole" NOT NULL,
    "action" "AuditAction" NOT NULL,
    "targetType" "AuditTargetType",
    "targetId" UUID,
    "result" "AuditResult" NOT NULL,
    "purpose" "AuditPurpose",
    "policy" TEXT,
    "reason" TEXT,
    "timestamp" TIMESTAMP(3) NOT NULL,
    "previousHash" TEXT NOT NULL,
    "eventHash" TEXT NOT NULL,
    "signature" BYTEA NOT NULL,
    "signingKeyRef" TEXT NOT NULL,
    "keyVersion" INTEGER NOT NULL,

    CONSTRAINT "audit_events_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "audit_heads" (
    "organizationId" UUID NOT NULL,
    "headHash" TEXT NOT NULL,
    "count" INTEGER NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "audit_heads_pkey" PRIMARY KEY ("organizationId")
);

-- CreateTable
CREATE TABLE "audit_anchors" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "headHash" TEXT NOT NULL,
    "count" INTEGER NOT NULL,
    "signature" BYTEA NOT NULL,
    "signingKeyRef" TEXT NOT NULL,
    "keyVersion" INTEGER NOT NULL,
    "timestamp" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "audit_anchors_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "audit_unattributed_events" (
    "id" UUID NOT NULL,
    "seq" BIGSERIAL NOT NULL,
    "actorUserId" UUID,
    "actorRole" "AuditActorRole" NOT NULL,
    "action" "AuditAction" NOT NULL,
    "targetType" "AuditTargetType",
    "targetId" UUID,
    "result" "AuditResult" NOT NULL,
    "purpose" "AuditPurpose",
    "policy" TEXT,
    "reason" TEXT,
    "timestamp" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "audit_unattributed_events_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "audit_events_organizationId_timestamp_idx" ON "audit_events"("organizationId", "timestamp");

-- CreateIndex
CREATE UNIQUE INDEX "audit_events_organizationId_seq_key" ON "audit_events"("organizationId", "seq");

-- CreateIndex
CREATE UNIQUE INDEX "audit_events_organizationId_previousHash_key" ON "audit_events"("organizationId", "previousHash");

-- CreateIndex
CREATE INDEX "audit_anchors_organizationId_count_idx" ON "audit_anchors"("organizationId", "count");

-- CreateIndex
CREATE UNIQUE INDEX "audit_unattributed_events_seq_key" ON "audit_unattributed_events"("seq");

-- CreateIndex
CREATE INDEX "audit_unattributed_events_timestamp_idx" ON "audit_unattributed_events"("timestamp");

-- AddForeignKey
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "audit_heads" ADD CONSTRAINT "audit_heads_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "audit_anchors" ADD CONSTRAINT "audit_anchors_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;


-- ---------------------------------------------------------------------------
-- Shape checks. The closed, PHI-free event shape is enforced here as well as
-- in the Zod schema (src/lib/audit/schema.ts): categorical fields are enums,
-- ids are UUID-typed, and the only two strings are constrained.
--   policy: a policy identifier (lower-case slug), never prose.
--   reason: printable ASCII, bounded. It carries the policy engine's own
--           reason strings, which are composed from roles, purposes and
--           resource types - never from record content.
-- ---------------------------------------------------------------------------
ALTER TABLE "audit_events"
  ADD CONSTRAINT "audit_events_seq_positive" CHECK ("seq" >= 1),
  ADD CONSTRAINT "audit_events_keyVersion_positive" CHECK ("keyVersion" >= 1),
  ADD CONSTRAINT "audit_events_eventHash_hex" CHECK ("eventHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "audit_events_previousHash_hex" CHECK ("previousHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "audit_events_signature_ed25519" CHECK (octet_length("signature") = 64),
  ADD CONSTRAINT "audit_events_signingKeyRef_nonempty" CHECK (length("signingKeyRef") > 0),
  ADD CONSTRAINT "audit_events_policy_slug" CHECK ("policy" IS NULL OR "policy" ~ '^[a-z0-9-]{1,64}$'),
  ADD CONSTRAINT "audit_events_reason_bounded" CHECK ("reason" IS NULL OR ("reason" ~ '^[ -~]+$' AND length("reason") <= 300)),
  ADD CONSTRAINT "audit_events_target_consistent" CHECK ("targetId" IS NULL OR "targetType" IS NOT NULL);

ALTER TABLE "audit_unattributed_events"
  ADD CONSTRAINT "audit_unattributed_events_policy_slug" CHECK ("policy" IS NULL OR "policy" ~ '^[a-z0-9-]{1,64}$'),
  ADD CONSTRAINT "audit_unattributed_events_reason_bounded" CHECK ("reason" IS NULL OR ("reason" ~ '^[ -~]+$' AND length("reason") <= 300)),
  ADD CONSTRAINT "audit_unattributed_events_target_consistent" CHECK ("targetId" IS NULL OR "targetType" IS NOT NULL);

ALTER TABLE "audit_heads"
  ADD CONSTRAINT "audit_heads_headHash_hex" CHECK ("headHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "audit_heads_count_nonnegative" CHECK ("count" >= 0);

ALTER TABLE "audit_anchors"
  ADD CONSTRAINT "audit_anchors_headHash_hex" CHECK ("headHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "audit_anchors_count_nonnegative" CHECK ("count" >= 0),
  ADD CONSTRAINT "audit_anchors_keyVersion_positive" CHECK ("keyVersion" >= 1),
  ADD CONSTRAINT "audit_anchors_signature_ed25519" CHECK (octet_length("signature") = 64);

-- ---------------------------------------------------------------------------
-- audit_events: strictly append-only. Unlike medical_records there is no
-- write-once carve-out: an event is inserted fully formed (signed, chained)
-- and never touched again. Every UPDATE and every DELETE is refused.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION audit_events_append_only()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only: % is not permitted (id=%)', TG_OP, OLD.id;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_append_only_trigger
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

-- ---------------------------------------------------------------------------
-- audit_heads: forward-only, exactly like chain_heads.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION audit_heads_forward_only()
RETURNS TRIGGER AS $$
BEGIN
  IF (TG_OP = 'DELETE') THEN
    RAISE EXCEPTION 'audit_heads is forward-only: DELETE is not permitted (org=%)', OLD."organizationId";
  END IF;

  IF (NEW."organizationId" IS DISTINCT FROM OLD."organizationId") THEN
    RAISE EXCEPTION 'audit_heads: organizationId is immutable (org=%)', OLD."organizationId";
  END IF;

  IF (NEW."count" IS DISTINCT FROM OLD."count" + 1) THEN
    RAISE EXCEPTION 'audit_heads is forward-only: count must advance by exactly 1 (org=%, % -> %)',
      OLD."organizationId", OLD."count", NEW."count";
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_heads_forward_only_trigger
BEFORE UPDATE OR DELETE ON audit_heads
FOR EACH ROW EXECUTE FUNCTION audit_heads_forward_only();

-- ---------------------------------------------------------------------------
-- audit_anchors and audit_unattributed_events: strictly append-only.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION audit_append_only_generic()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION '% is append-only: % is not permitted (id=%)', TG_TABLE_NAME, TG_OP, OLD.id;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_anchors_append_only_trigger
BEFORE UPDATE OR DELETE ON audit_anchors
FOR EACH ROW EXECUTE FUNCTION audit_append_only_generic();

CREATE TRIGGER audit_unattributed_events_append_only_trigger
BEFORE UPDATE OR DELETE ON audit_unattributed_events
FOR EACH ROW EXECUTE FUNCTION audit_append_only_generic();
