import type { Prisma } from "@/generated/prisma/client";
import type { BreakGlassReason, Role } from "@/generated/prisma/enums";
import { isBreakGlassActive } from "@/lib/authz";
import { now } from "@/lib/clock";
import { deserialize, encryptRecord, hashObjectHex } from "@/lib/crypto";
import { toBytes } from "@/lib/chain/head";
import { prisma } from "@/lib/db";

/**
 * Break-glass: emergency, time-boxed access for ONE doctor to ONE patient.
 *
 * ─── What unlocks it ──────────────────────────────────────────────────────
 *
 *   - role DOCTOR, in an organisation, purpose EMERGENCY (break-glass policy),
 *   - a session established with MFA (route: guard requireMfa),
 *   - a FRESH re-authentication: password + TOTP re-entered at most 5 minutes
 *     ago (route reads the session's reauthAt claim; re-checked here, and by
 *     a CHECK constraint on the row),
 *   - a reason CATEGORY from a closed enum and a free-text justification.
 *
 * ─── What it grants ───────────────────────────────────────────────────────
 *
 * Read/list of that one patient's chart under purpose EMERGENCY, for a FIXED
 * 30 minutes from the grant. Expiry is evaluated at each decision (lib/authz
 * break-glass policy); nothing runs in the background. Every read under it is
 * its own RECORD_READ event with policy "break-glass".
 *
 * ─── The justification may contain PHI ────────────────────────────────────
 *
 * It is envelope-encrypted with the grant id as AAD (exactly as a record
 * payload is) and stored ONLY on the grant row. It is never written to an
 * audit event and never returned by any route. The audit event carries the
 * reason category and `justificationHash`:
 *
 *     sha256(canonicalize({ domain, grantId, justification }))
 *
 * which binds the signed audit event to the stored ciphertext's plaintext. It
 * is salted by the grant id, so equal justifications hash differently, but
 * the grant id is not secret: a short, guessable justification could be
 * confirmed by someone holding the audit log who guesses it exactly. See
 * README "Known limits". There is deliberately no decrypt path in this
 * module; reading justifications is a future privacy-officer workflow.
 *
 * ─── Immutable ────────────────────────────────────────────────────────────
 *
 * Grants and revocations are INSERT-only (trigger refuses UPDATE/DELETE).
 * Ending a grant early inserts a BreakGlassRevocation.
 */

/** Fixed lifetime. The DB CHECK enforces the same upper bound. */
export const BREAK_GLASS_LIFETIME_MS = 30 * 60 * 1000;

/** Must match lib/auth REAUTH_MAX_AGE_MS and the DB CHECK. */
const REAUTH_MAX_AGE_MS = 5 * 60 * 1000;

const JUSTIFICATION_HASH_DOMAIN = "medrec.break-glass.justification.v1";

export function justificationHash(grantId: string, justification: string): string {
  return hashObjectHex({ domain: JUSTIFICATION_HASH_DOMAIN, grantId, justification });
}

/** What the audit hook is told. PHI-FREE: no justification, no patient id. */
export interface BreakGlassChange {
  grantId: string;
  organizationId: string;
  reasonCategory: BreakGlassReason;
  justificationHash: string;
  expiresAt: Date;
}

/** Same contract as lib/auth's AccountAuditHook. */
export interface BreakGlassAuditHook<TChange> {
  write(tx: Prisma.TransactionClient, change: TChange): Promise<void>;
  transactionOptions?: {
    isolationLevel?: Prisma.TransactionIsolationLevel;
    maxWait?: number;
    timeout?: number;
  };
}

export interface BreakGlassActor {
  id: string;
  role: Role;
  organizationId: string | null;
}

export interface BreakGlassGrantView {
  id: string;
  doctorId: string;
  organizationId: string;
  patientId: string;
  reasonCategory: BreakGlassReason;
  justificationHash: string;
  reauthenticatedAt: Date;
  grantedAt: Date;
  expiresAt: Date;
  revokedAt: Date | null;
  status: "ACTIVE" | "EXPIRED" | "REVOKED";
}

/** Every column EXCEPT the justification ciphertext and its key material. */
const GRANT_SELECT = {
  id: true,
  doctorId: true,
  organizationId: true,
  patientId: true,
  reasonCategory: true,
  justificationHash: true,
  reauthenticatedAt: true,
  grantedAt: true,
  expiresAt: true,
  revocation: { select: { revokedAt: true } },
} as const;

type GrantRow = Prisma.BreakGlassGrantGetPayload<{ select: typeof GRANT_SELECT }>;

function toView(row: GrantRow, asOf: Date): BreakGlassGrantView {
  const revoked = row.revocation !== null;
  return {
    id: row.id,
    doctorId: row.doctorId,
    organizationId: row.organizationId,
    patientId: row.patientId,
    reasonCategory: row.reasonCategory,
    justificationHash: row.justificationHash,
    reauthenticatedAt: row.reauthenticatedAt,
    grantedAt: row.grantedAt,
    expiresAt: row.expiresAt,
    revokedAt: row.revocation?.revokedAt ?? null,
    status: revoked
      ? "REVOKED"
      : isBreakGlassActive({ ...row, revoked }, asOf)
        ? "ACTIVE"
        : "EXPIRED",
  };
}

export type RequestBreakGlassResult =
  | { ok: true; grant: BreakGlassGrantView }
  | { ok: false; reason: "NOT_A_DOCTOR" | "REAUTH_STALE" | "PATIENT_NOT_FOUND" };

export async function requestBreakGlass(params: {
  doctor: BreakGlassActor;
  patientId: string;
  reasonCategory: BreakGlassReason;
  justification: string;
  /** From the session's reauthAt claim. */
  reauthenticatedAt: Date;
  audit: BreakGlassAuditHook<BreakGlassChange>;
}): Promise<RequestBreakGlassResult> {
  const { doctor, patientId, reasonCategory, justification, reauthenticatedAt, audit } = params;

  // Defence in depth; the policy already required this.
  if (doctor.role !== "DOCTOR" || !doctor.organizationId) {
    return { ok: false, reason: "NOT_A_DOCTOR" };
  }

  const asOf = now();
  const age = asOf.getTime() - reauthenticatedAt.getTime();
  if (!(age >= 0 && age <= REAUTH_MAX_AGE_MS)) {
    return { ok: false, reason: "REAUTH_STALE" };
  }

  const patient = await prisma.patientProfile.findUnique({
    where: { id: patientId },
    select: { id: true },
  });
  if (!patient) return { ok: false, reason: "PATIENT_NOT_FOUND" };

  const grantId = crypto.randomUUID();
  // Sealed before the transaction, like a record payload: the KMS data-key
  // call does not run while the audit head is locked.
  const envelope = await encryptRecord(justification, { aad: grantId });
  const parts = deserialize(envelope.payload);
  const hash = justificationHash(grantId, justification);
  const expiresAt = new Date(asOf.getTime() + BREAK_GLASS_LIFETIME_MS);
  const organizationId = doctor.organizationId;

  const row = await prisma.$transaction(async (tx) => {
    const created = await tx.breakGlassGrant.create({
      data: {
        id: grantId,
        doctorId: doctor.id,
        organizationId,
        patientId,
        reasonCategory,
        justificationCiphertext: toBytes(parts.ciphertext),
        justificationWrappedDek: toBytes(Buffer.from(envelope.wrappedDek, "utf8")),
        justificationIv: toBytes(parts.iv),
        justificationAuthTag: toBytes(parts.authTag),
        justificationHash: hash,
        reauthenticatedAt,
        grantedAt: asOf,
        expiresAt,
      },
      select: GRANT_SELECT,
    });
    // Same transaction: no grant exists unless its event committed.
    await audit.write(tx, {
      grantId,
      organizationId,
      reasonCategory,
      justificationHash: hash,
      expiresAt,
    });
    return created;
  }, audit.transactionOptions);

  return { ok: true, grant: toView(row, asOf) };
}

export type RevokeBreakGlassResult =
  | { ok: true; grant: BreakGlassGrantView }
  | { ok: false; reason: "NOT_FOUND" | "ALREADY_REVOKED" };

/** The grant's routing facts, for guard()'s resource resolver. */
export async function breakGlassGrantOwner(
  grantId: string,
): Promise<{ doctorId: string; organizationId: string; patientId: string } | null> {
  return prisma.breakGlassGrant.findUnique({
    where: { id: grantId },
    select: { doctorId: true, organizationId: true, patientId: true },
  });
}

export async function revokeBreakGlass(params: {
  doctor: BreakGlassActor;
  grantId: string;
  audit: BreakGlassAuditHook<{ grantId: string; organizationId: string }>;
}): Promise<RevokeBreakGlassResult> {
  const { doctor, grantId, audit } = params;

  const grant = await prisma.breakGlassGrant.findFirst({
    where: { id: grantId, doctorId: doctor.id },
    select: { organizationId: true, revocation: { select: { id: true } } },
  });
  if (!grant) return { ok: false, reason: "NOT_FOUND" };
  if (grant.revocation) return { ok: false, reason: "ALREADY_REVOKED" };

  const asOf = now();
  try {
    await prisma.$transaction(async (tx) => {
      await tx.breakGlassRevocation.create({
        data: { id: crypto.randomUUID(), grantId, revokedBy: doctor.id, revokedAt: asOf },
        select: { id: true },
      });
      await audit.write(tx, { grantId, organizationId: grant.organizationId });
    }, audit.transactionOptions);
  } catch (error) {
    if (isUniqueViolation(error)) return { ok: false, reason: "ALREADY_REVOKED" };
    throw error;
  }

  const row = await prisma.breakGlassGrant.findUniqueOrThrow({
    where: { id: grantId },
    select: GRANT_SELECT,
  });
  return { ok: true, grant: toView(row, asOf) };
}

export interface BreakGlassReviewEntry extends BreakGlassGrantView {
  /** Committed ALLOW events under this grant (policy break-glass), any org's log. */
  readsUnderGrant: number;
}

/**
 * An organisation's break-glass grants for after-the-fact review, newest
 * first. PHI-free: the justification ciphertext is not even selected.
 */
export async function listBreakGlassGrants(
  organizationId: string,
  options: { limit?: number } = {},
): Promise<BreakGlassReviewEntry[]> {
  const asOf = now();
  const rows = await prisma.breakGlassGrant.findMany({
    where: { organizationId },
    select: GRANT_SELECT,
    orderBy: { grantedAt: "desc" },
    take: Math.min(Math.max(options.limit ?? 100, 1), 200),
  });
  if (rows.length === 0) return [];

  // Reads under a grant are audited with policy "break-glass" and a reason
  // naming the grant id (lib/authz break-glass policy).
  const reads = await prisma.auditEvent.findMany({
    where: {
      policy: "break-glass",
      result: "ALLOW",
      action: { in: ["RECORD_READ", "RECORD_LIST", "PATIENT_PROFILE_READ", "RECORD_VERSIONS_LIST"] },
      OR: rows.map((row) => ({ reason: { contains: `grant ${row.id},` } })),
    },
    select: { reason: true },
  });

  return rows.map((row) => ({
    ...toView(row, asOf),
    readsUnderGrant: reads.filter((event) => event.reason?.includes(`grant ${row.id},`)).length,
  }));
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "P2002"
  );
}
