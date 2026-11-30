import { z } from "zod";

import {
  AuditAction,
  AuditActorRole,
  AuditPurpose,
  AuditResult,
  AuditTargetType,
} from "@/generated/prisma/enums";
import type { Role } from "@/generated/prisma/enums";
import type { Purpose } from "@/lib/authz";

/**
 * The closed, PHI-free shape of an audit event (design decision D).
 *
 * These are ALL the things an audit event can say:
 *
 *   actorUserId, actorRole, organizationId, action, targetType, targetId,
 *   result, purpose, policy, reason, timestamp
 *
 * and nothing else. `.strict()` rejects any extra key, so there is no
 * "metadata" or "details" escape hatch to put a diagnosis in. Every
 * categorical field is an enum (mirrored by a Postgres enum), ids must be
 * UUIDs (mirrored by UUID-typed columns), and the two strings are
 * constrained: `policy` is a slug, `reason` is bounded printable ASCII
 * (both mirrored by CHECK constraints in the migration).
 *
 * `reason` holds the policy engine's OWN strings (lib/authz), which are
 * composed only from roles, purposes, relationship types and resource types,
 * or one of the fixed authentication reasons below. Callers must never build
 * a reason from request bodies or record content.
 *
 * `actorOrganizationId` and `targetOrganizationId` are inputs to ORG
 * RESOLUTION only (see append.ts). The event stores the single resolved
 * `organizationId`.
 *
 * `timestamp` is not an input: it is fixed inside the chain lock.
 */

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const uuid = z.string().regex(UUID_RE, "must be a UUID");

export const POLICY_RE = /^[a-z0-9-]{1,64}$/;
export const REASON_RE = /^[ -~]{1,300}$/;

export const auditEventInputSchema = z
  .object({
    actorUserId: uuid.nullish(),
    actorRole: z.enum(AuditActorRole),
    actorOrganizationId: uuid.nullish(),
    action: z.enum(AuditAction),
    targetType: z.enum(AuditTargetType).nullish(),
    targetId: uuid.nullish(),
    targetOrganizationId: uuid.nullish(),
    result: z.enum(AuditResult),
    purpose: z.enum(AuditPurpose).nullish(),
    policy: z.string().regex(POLICY_RE, "must be a policy identifier").nullish(),
    reason: z.string().regex(REASON_RE, "must be bounded printable ASCII").nullish(),
  })
  .strict()
  .refine(
    (event) => event.targetId == null || event.targetType != null,
    "targetId requires targetType",
  );

export type AuditEventInput = z.input<typeof auditEventInputSchema>;

/** The validated event with every optional field normalised to null. */
export interface NormalizedAuditEvent {
  actorUserId: string | null;
  actorRole: AuditActorRole;
  actorOrganizationId: string | null;
  action: AuditAction;
  targetType: AuditTargetType | null;
  targetId: string | null;
  targetOrganizationId: string | null;
  result: AuditResult;
  purpose: AuditPurpose | null;
  policy: string | null;
  reason: string | null;
}

export function normalizeAuditEvent(input: unknown): NormalizedAuditEvent {
  const parsed = auditEventInputSchema.parse(input);
  return {
    actorUserId: parsed.actorUserId?.toLowerCase() ?? null,
    actorRole: parsed.actorRole,
    actorOrganizationId: parsed.actorOrganizationId?.toLowerCase() ?? null,
    action: parsed.action,
    targetType: parsed.targetType ?? null,
    targetId: parsed.targetId?.toLowerCase() ?? null,
    targetOrganizationId: parsed.targetOrganizationId?.toLowerCase() ?? null,
    result: parsed.result,
    purpose: parsed.purpose ?? null,
    policy: parsed.policy ?? null,
    reason: parsed.reason ?? null,
  };
}

/** A route param or other untrusted id: kept only if it is a UUID. */
export function uuidOrNull(value: string | null | undefined): string | null {
  return value && UUID_RE.test(value) ? value.toLowerCase() : null;
}

// ---------------------------------------------------------------------------
// Actors
// ---------------------------------------------------------------------------

export interface AuditActor {
  actorUserId: string | null;
  actorRole: AuditActorRole;
  actorOrganizationId: string | null;
}

/** An authenticated principal or record actor. */
export function actorOf(user: {
  id: string;
  role: Role;
  organizationId: string | null;
}): AuditActor {
  return {
    actorUserId: user.id,
    actorRole: user.role,
    actorOrganizationId: user.organizationId,
  };
}

/** No human actor: e.g. an anchor signed by a scheduled job or a script. */
export function systemActor(organizationId: string): AuditActor {
  return {
    actorUserId: null,
    actorRole: "SYSTEM",
    actorOrganizationId: organizationId,
  };
}

export const ANONYMOUS_ACTOR: AuditActor = {
  actorUserId: null,
  actorRole: "ANONYMOUS",
  actorOrganizationId: null,
};

/** lib/authz Purpose -> AuditPurpose (identical vocabularies). */
export function auditPurpose(purpose: Purpose | null | undefined): AuditPurpose | null {
  return purpose ?? null;
}

// ---------------------------------------------------------------------------
// Fixed reasons for events the policy engine does not produce.
//
// Authentication outcomes and guard pre-checks. A closed list, so these
// reasons are as PHI-free as the policy engine's own. Note INVALID_CREDENTIALS
// is the same string for an unknown email and a wrong password, as it is in
// the HTTP response.
// ---------------------------------------------------------------------------

export const AUDIT_REASONS = {
  PASSWORD_VERIFIED: "Password verified.",
  PASSWORD_AND_TOTP_VERIFIED: "Password and authenticator code verified.",
  INVALID_CREDENTIALS: "Invalid email or password.",
  MFA_REQUIRED: "Password verified; authenticator code required.",
  INVALID_MFA_TOKEN: "Authenticator code rejected.",
  SESSION_ENDED: "Session cookie cleared.",
  NO_SESSION: "No valid session was presented.",
  NO_SESSION_COOKIE: "No session cookie was presented.",
  SESSION_INVALID: "Session is invalid or expired.",
  SESSION_MFA_REQUIRED: "This action requires a session established with MFA.",
  PURPOSE_REQUIRED: "No valid purpose-of-use was declared.",
  RESOURCE_UNRESOLVED: "The target resource could not be resolved.",
  INTEGRITY_FAILURE: "Stored record failed its integrity check; not disclosed.",
  ANCHOR_SIGNED: "Chain head checkpoint signed by the organisation key.",
  ACCOUNT_REGISTERED: "Account created by self-service registration.",
  REAUTHENTICATED: "Password and authenticator code re-entered mid-session.",
  REAUTH_REQUIRED:
    "Break-glass requires password and authenticator code re-entered within the last 5 minutes.",
  CONSENT_GRANTED: "Patient granted consent (authenticated by the patient's MFA session).",
  CONSENT_REVOKED: "Patient revoked consent; effective for the next request.",
  BREAK_GLASS_ENDED: "Break-glass grant ended early by its doctor.",
  MERKLE_BATCH_SEALED: "Merkle batch over the record chain signed by the organisation key.",
} as const;

/** Fixed policy identifiers for guard pre-checks and authentication. */
export const AUDIT_POLICIES = {
  AUTHENTICATION: "authentication",
  AUTHENTICATION_REQUIRED: "authentication-required",
  MFA_REQUIRED: "mfa-required",
  PURPOSE_REQUIRED: "purpose-required",
  RESOURCE_RESOLUTION: "resource-resolution",
  REGISTRATION: "registration",
  BREAK_GLASS: "break-glass",
} as const;

/**
 * What a service needs to write a request's audit event itself, inside its
 * own transaction (createRecord / amendRecord / getRecord). `RequestAudit`
 * from lib/http/guard satisfies it.
 *
 * `markCommitted` is called once the event is durably committed, so the guard
 * does not write a second event for the same request.
 */
export interface ServiceAuditContext {
  purpose: Purpose | null;
  policy: string | null;
  reason: string | null;
  markCommitted(): void;
}
