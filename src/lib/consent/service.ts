import type { Prisma } from "@/generated/prisma/client";
import type { ConsentPurpose, RecordType } from "@/generated/prisma/enums";
import { isConsentActive } from "@/lib/authz";
import { now } from "@/lib/clock";
import { prisma } from "@/lib/db";

import type { GrantConsentInput } from "./schemas";

/**
 * Patient consent: grant, revoke, list.
 *
 * ─── Event-sourced, append-only ───────────────────────────────────────────
 *
 * A grant is one INSERT into consent_grants; a revocation is one INSERT into
 * consent_revocations (UNIQUE per grant). Nothing here, or anywhere, updates
 * or deletes either table, and a Postgres trigger refuses it even from raw
 * SQL. Whether a consent is ACTIVE is computed at each access decision
 * (lib/authz consent policy) from its window and whether a revocation row
 * exists. There is no expiry job.
 *
 * ─── Audited in the same transaction ──────────────────────────────────────
 *
 * Grant and revoke take a REQUIRED `ConsentAuditHook` and run its `write`
 * inside the same `$transaction` as the INSERT (the AccountAuditHook pattern
 * from lib/auth). If the audit event cannot be written the grant or
 * revocation rolls back: a consent can never come into force, or be ended,
 * unrecorded. The hook is required, not optional, so there is no unaudited
 * call path to forget about.
 *
 * ─── Authenticated, NOT patient-signed (known limit) ──────────────────────
 *
 * A consent is authenticated by the patient's MFA session: only the patient
 * (consent-management policy, MFA required by the route) can create one, and
 * its CONSENT_GRANT event is signed into the GRANTEE organisation's audit
 * chain. But patients hold no signing key, so the consent row itself carries
 * no patient signature. A table owner who disables the trigger could insert a
 * consent the patient never gave; it would lack a matching signed audit
 * event, which is how it would be noticed - not prevented. Patient-held keys
 * (e.g. WebAuthn-signed consents) are future work.
 *
 * LOCK ORDER: the transaction takes no record-chain lock, only the grantee
 * organisation's audit head (inside `write`), so it adds no cycle to
 * "chain head first, audit head second".
 */

/** What the audit hook is told about the change. PHI-free ids only. */
export interface ConsentChange {
  consentId: string;
  /**
   * The grantee's organisation: whose audit chain the event joins. Null only
   * on a revoke whose user grantee has since left every organisation; that
   * event goes to the unattributed store rather than blocking the revoke.
   */
  granteeOrganizationId: string | null;
}

/** Same contract as lib/auth's AccountAuditHook. */
export interface ConsentAuditHook {
  write(tx: Prisma.TransactionClient, change: ConsentChange): Promise<void>;
  transactionOptions?: {
    isolationLevel?: Prisma.TransactionIsolationLevel;
    maxWait?: number;
    timeout?: number;
  };
}

/** Roles that can be named as a grantee (the clinical-access roles). */
const GRANTEE_ROLES = new Set(["DOCTOR", "NURSE", "LAB_TECH"]);

export type ConsentStatus = "ACTIVE" | "NOT_YET_VALID" | "EXPIRED" | "REVOKED";

export interface ConsentView {
  id: string;
  patientId: string;
  grantee: { userId: string } | { organizationId: string };
  purposes: ConsentPurpose[];
  recordTypes: RecordType[];
  validFrom: Date;
  validUntil: Date;
  createdAt: Date;
  revokedAt: Date | null;
  /** As of the moment this view was built. Advisory; policies recompute it. */
  status: ConsentStatus;
}

const CONSENT_SELECT = {
  id: true,
  patientId: true,
  granteeUserId: true,
  granteeOrganizationId: true,
  purposes: true,
  recordTypes: true,
  validFrom: true,
  validUntil: true,
  createdAt: true,
  revocation: { select: { revokedAt: true } },
} as const;

type ConsentRow = Prisma.ConsentGrantGetPayload<{ select: typeof CONSENT_SELECT }>;

function statusOf(row: ConsentRow, asOf: Date): ConsentStatus {
  if (row.revocation) return "REVOKED";
  if (isConsentActive({ ...row, revoked: false }, asOf)) return "ACTIVE";
  return asOf < row.validFrom ? "NOT_YET_VALID" : "EXPIRED";
}

function toView(row: ConsentRow, asOf: Date): ConsentView {
  return {
    id: row.id,
    patientId: row.patientId,
    grantee: row.granteeUserId
      ? { userId: row.granteeUserId }
      : { organizationId: row.granteeOrganizationId! },
    purposes: row.purposes,
    recordTypes: row.recordTypes,
    validFrom: row.validFrom,
    validUntil: row.validUntil,
    createdAt: row.createdAt,
    revokedAt: row.revocation?.revokedAt ?? null,
    status: statusOf(row, asOf),
  };
}

export type GrantConsentResult =
  | { ok: true; consent: ConsentView }
  | { ok: false; reason: "NOT_OWN_RECORD" | "GRANTEE_NOT_ELIGIBLE" | "WINDOW_ALREADY_ENDED" };

/**
 * Resolves the grantee to the organisation whose chain will hold the audit
 * event. A user grantee must hold a clinical role in an organisation; an
 * organisation grantee must exist. Anything else is refused with one reason,
 * so the response does not reveal which ids exist.
 */
async function granteeOrganization(
  grantee: GrantConsentInput["grantee"],
): Promise<string | null> {
  if ("userId" in grantee) {
    const user = await prisma.user.findUnique({
      where: { id: grantee.userId },
      select: { role: true, organizationId: true },
    });
    if (!user || !GRANTEE_ROLES.has(user.role) || !user.organizationId) return null;
    return user.organizationId;
  }
  const org = await prisma.organization.findUnique({
    where: { id: grantee.organizationId },
    select: { id: true },
  });
  return org?.id ?? null;
}

async function ownsProfile(patientUserId: string, patientId: string): Promise<boolean> {
  const profile = await prisma.patientProfile.findUnique({
    where: { id: patientId },
    select: { userId: true },
  });
  return profile?.userId === patientUserId;
}

export async function grantConsent(params: {
  patientUserId: string;
  patientId: string;
  input: GrantConsentInput;
  audit: ConsentAuditHook;
}): Promise<GrantConsentResult> {
  const { patientUserId, patientId, input, audit } = params;

  // Defence in depth: guard() already required SELF via consent-management.
  if (!(await ownsProfile(patientUserId, patientId))) {
    return { ok: false, reason: "NOT_OWN_RECORD" };
  }

  const organizationId = await granteeOrganization(input.grantee);
  if (!organizationId) return { ok: false, reason: "GRANTEE_NOT_ELIGIBLE" };

  const asOf = now();
  const validFrom = input.validFrom ?? asOf;
  if (input.validUntil <= validFrom || input.validUntil <= asOf) {
    return { ok: false, reason: "WINDOW_ALREADY_ENDED" };
  }

  const consentId = crypto.randomUUID();
  const row = await prisma.$transaction(async (tx) => {
    const created = await tx.consentGrant.create({
      data: {
        id: consentId,
        patientId,
        granteeUserId: "userId" in input.grantee ? input.grantee.userId : null,
        granteeOrganizationId:
          "organizationId" in input.grantee ? input.grantee.organizationId : null,
        purposes: input.purposes,
        recordTypes: input.recordTypes,
        validFrom,
        validUntil: input.validUntil,
        grantedBy: patientUserId,
        createdAt: asOf,
      },
      select: CONSENT_SELECT,
    });
    // Same transaction: a failed audit write rolls the grant back.
    await audit.write(tx, { consentId, granteeOrganizationId: organizationId });
    return created;
  }, audit.transactionOptions);

  return { ok: true, consent: toView(row, asOf) };
}

export type RevokeConsentResult =
  | { ok: true; consent: ConsentView }
  | { ok: false; reason: "NOT_FOUND" | "ALREADY_REVOKED" };

export async function revokeConsent(params: {
  patientUserId: string;
  patientId: string;
  consentId: string;
  audit: ConsentAuditHook;
}): Promise<RevokeConsentResult> {
  const { patientUserId, patientId, consentId, audit } = params;

  if (!(await ownsProfile(patientUserId, patientId))) {
    return { ok: false, reason: "NOT_FOUND" };
  }

  const grant = await prisma.consentGrant.findFirst({
    where: { id: consentId, patientId },
    select: {
      granteeOrganizationId: true,
      granteeUser: { select: { organizationId: true } },
      revocation: { select: { id: true } },
    },
  });
  if (!grant) return { ok: false, reason: "NOT_FOUND" };
  if (grant.revocation) return { ok: false, reason: "ALREADY_REVOKED" };

  // The grantee's org at grant time was validated to exist; the user's org is
  // re-read here (a grantee who has since left every org has none).
  const organizationId = grant.granteeOrganizationId ?? grant.granteeUser?.organizationId ?? null;

  const asOf = now();
  try {
    await prisma.$transaction(async (tx) => {
      await tx.consentRevocation.create({
        data: { id: crypto.randomUUID(), consentId, revokedBy: patientUserId, revokedAt: asOf },
        select: { id: true },
      });
      // A patient must always be able to revoke: if the grantee has left
      // every organisation the event is unattributed, never skipped.
      await audit.write(tx, { consentId, granteeOrganizationId: organizationId });
    }, audit.transactionOptions);
  } catch (error) {
    // Two concurrent revokes: the UNIQUE(consentId) index lets one win.
    if (isUniqueViolation(error)) return { ok: false, reason: "ALREADY_REVOKED" };
    throw error;
  }

  const row = await prisma.consentGrant.findUniqueOrThrow({
    where: { id: consentId },
    select: CONSENT_SELECT,
  });
  return { ok: true, consent: toView(row, asOf) };
}

/** A patient's consents, newest first, with status as of now. */
export async function listConsents(patientId: string): Promise<ConsentView[]> {
  const asOf = now();
  const rows = await prisma.consentGrant.findMany({
    where: { patientId },
    select: CONSENT_SELECT,
    orderBy: { createdAt: "desc" },
    take: 200,
  });
  return rows.map((row) => toView(row, asOf));
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "P2002"
  );
}
