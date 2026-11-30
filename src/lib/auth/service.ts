import type { Prisma } from "@/generated/prisma/client";
import type { Role } from "@/generated/prisma/enums";
import { prisma } from "@/lib/db";

import {
  createEnrolmentChallenge,
  verifyTotp,
  type EnrolmentChallenge,
} from "./mfa";
import { dummyVerify, hashPassword, needsRehash, verifyPassword } from "./password";
import type { LoginInput, ReauthenticateInput, RegisterInput } from "./schemas";

/**
 * Authentication use-cases: proving *who* someone is.
 *
 * This module knows nothing about permissions. Deciding what an authenticated
 * principal may do is entirely the job of `lib/authz`.
 */

/** The authenticated principal, as the rest of the app sees it. */
export interface Principal {
  id: string;
  email: string;
  role: Role;
  organizationId: string | null;
  mfaEnabled: boolean;
  /** True when this request's session was established with a second factor. */
  mfaSatisfied: boolean;
}

/**
 * A write the CALLER wants committed atomically with an account change.
 *
 * Register, MFA enrolment and MFA activation run their user write and
 * `write(tx, ...)` in ONE database transaction. If `write` throws, the
 * account change rolls back and the error propagates unchanged.
 *
 * This is how the routes put their audit event in the same transaction
 * without lib/auth importing lib/audit (invariant 5: authentication stays
 * separate). lib/auth only knows "something else must commit with this".
 *
 * `transactionOptions` lets the caller size the transaction for what `write`
 * does (an audit append waits on its organisation's audit-head lock).
 *
 * LOCK ORDER: the transaction locks the users row first (the UPDATE/INSERT),
 * and `write` may then take the audit head. Nothing takes the audit head and
 * then a users row, so this adds no deadlock cycle.
 */
export interface AccountAuditHook {
  write(
    tx: Prisma.TransactionClient,
    account: { id: string; role: Role; organizationId: string | null },
  ): Promise<void>;
  transactionOptions?: {
    isolationLevel?: Prisma.TransactionIsolationLevel;
    maxWait?: number;
    timeout?: number;
  };
}

export type RegisterResult =
  | { ok: true; principal: Principal }
  | { ok: false; reason: "EMAIL_TAKEN" | "UNKNOWN_ORGANIZATION" };

/**
 * The account a failed attempt was made against, for the audit trail only.
 * Absent when the email matches no account. Route handlers must never put it
 * in a response: the HTTP answer stays identical for an unknown email and a
 * wrong password.
 */
export interface LoginSubject {
  id: string;
  role: Role;
  organizationId: string | null;
}

export type LoginResult =
  | { ok: true; principal: Principal }
  | { ok: false; reason: "INVALID_CREDENTIALS"; subject?: LoginSubject }
  /** Password was correct, but the account has MFA and no code was supplied. */
  | { ok: false; reason: "MFA_REQUIRED"; subject: LoginSubject }
  | { ok: false; reason: "INVALID_MFA_TOKEN"; subject: LoginSubject };

export async function register(
  input: RegisterInput,
  audit?: AccountAuditHook,
): Promise<RegisterResult> {
  const organizationId = input.organizationId ?? null;

  if (organizationId) {
    const organization = await prisma.organization.findUnique({
      where: { id: organizationId },
      select: { id: true },
    });
    if (!organization) {
      return { ok: false, reason: "UNKNOWN_ORGANIZATION" };
    }
  }

  const passwordHash = await hashPassword(input.password);

  try {
    const user = await prisma.$transaction(async (tx) => {
      const created = await tx.user.create({
        data: {
          email: input.email,
          passwordHash,
          role: input.role,
          organizationId,
        },
        select: {
          id: true,
          email: true,
          role: true,
          organizationId: true,
          mfaEnabledAt: true,
        },
      });
      // Same transaction: a failed audit write rolls the account back.
      await audit?.write(tx, {
        id: created.id,
        role: created.role,
        organizationId: created.organizationId,
      });
      return created;
    }, audit?.transactionOptions);

    return {
      ok: true,
      principal: {
        id: user.id,
        email: user.email,
        role: user.role,
        organizationId: user.organizationId,
        mfaEnabled: user.mfaEnabledAt !== null,
        mfaSatisfied: false,
      },
    };
  } catch (error) {
    if (isUniqueViolation(error)) {
      return { ok: false, reason: "EMAIL_TAKEN" };
    }
    throw error;
  }
}

export async function login(input: LoginInput): Promise<LoginResult> {
  const user = await prisma.user.findUnique({
    where: { email: input.email },
    select: {
      id: true,
      email: true,
      passwordHash: true,
      role: true,
      organizationId: true,
      mfaSecret: true,
      mfaEnabledAt: true,
      mfaLastTimeStep: true,
    },
  });

  if (!user) {
    // Spend comparable CPU on a miss so response time does not reveal whether
    // the address is registered.
    await dummyVerify();
    return { ok: false, reason: "INVALID_CREDENTIALS" };
  }

  const subject: LoginSubject = {
    id: user.id,
    role: user.role,
    organizationId: user.organizationId,
  };

  if (!(await verifyPassword(user.passwordHash, input.password))) {
    return { ok: false, reason: "INVALID_CREDENTIALS", subject };
  }

  const mfaEnabled = user.mfaEnabledAt !== null && user.mfaSecret !== null;

  if (mfaEnabled) {
    if (!input.totp) {
      return { ok: false, reason: "MFA_REQUIRED", subject };
    }

    const verification = await verifyTotp({
      sealedSecret: user.mfaSecret!,
      token: input.totp,
      lastAcceptedTimeStep: user.mfaLastTimeStep,
    });

    if (!verification.valid) {
      return { ok: false, reason: "INVALID_MFA_TOKEN", subject };
    }

    // Burn the time step so this code cannot be replayed while still in window.
    await prisma.user.update({
      where: { id: user.id },
      data: { mfaLastTimeStep: verification.timeStep },
    });
  }

  if (needsRehash(user.passwordHash)) {
    await prisma.user.update({
      where: { id: user.id },
      data: { passwordHash: await hashPassword(input.password) },
    });
  }

  return {
    ok: true,
    principal: {
      id: user.id,
      email: user.email,
      role: user.role,
      organizationId: user.organizationId,
      mfaEnabled,
      mfaSatisfied: mfaEnabled,
    },
  };
}

/**
 * Begins TOTP enrolment. The sealed seed is written immediately but
 * `mfaEnabledAt` stays null, so MFA is not enforced until the user proves
 * possession via `activateMfa`. That ordering keeps a half-finished enrolment
 * from locking someone out.
 */
export async function beginMfaEnrolment(
  userId: string,
  audit?: AccountAuditHook,
): Promise<EnrolmentChallenge | null> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { email: true, role: true, organizationId: true, mfaEnabledAt: true },
  });

  if (!user || user.mfaEnabledAt !== null) {
    // Re-enrolling an active authenticator requires an explicit reset flow.
    return null;
  }

  const challenge = await createEnrolmentChallenge(user.email);

  // Same transaction as the audit write: if it fails, the previous seed (or
  // none) is left exactly as it was, so a retry starts from a clean state.
  await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { id: userId },
      data: { mfaSecret: challenge.sealedSecret, mfaLastTimeStep: null },
    });
    await audit?.write(tx, { id: userId, role: user.role, organizationId: user.organizationId });
  }, audit?.transactionOptions);

  return challenge;
}

export type ActivateMfaResult =
  | { ok: true }
  | { ok: false; reason: "NOT_ENROLLING" | "INVALID_MFA_TOKEN" };

export async function activateMfa(
  userId: string,
  token: string,
  audit?: AccountAuditHook,
): Promise<ActivateMfaResult> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: {
      role: true,
      organizationId: true,
      mfaSecret: true,
      mfaEnabledAt: true,
      mfaLastTimeStep: true,
    },
  });

  if (!user?.mfaSecret || user.mfaEnabledAt !== null) {
    return { ok: false, reason: "NOT_ENROLLING" };
  }

  const verification = await verifyTotp({
    sealedSecret: user.mfaSecret,
    token,
    lastAcceptedTimeStep: user.mfaLastTimeStep,
  });

  if (!verification.valid) {
    return { ok: false, reason: "INVALID_MFA_TOKEN" };
  }

  // Same transaction as the audit write: if it fails, MFA stays un-enforced
  // and the time step stays unburned, so the same code can be retried.
  await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { id: userId },
      data: { mfaEnabledAt: new Date(), mfaLastTimeStep: verification.timeStep },
    });
    await audit?.write(tx, { id: userId, role: user.role, organizationId: user.organizationId });
  }, audit?.transactionOptions);

  return { ok: true };
}

export type ReauthenticateResult =
  | { ok: true }
  | { ok: false; reason: "INVALID_CREDENTIALS" | "MFA_NOT_ENABLED" | "INVALID_MFA_TOKEN" };

/**
 * Step-up re-authentication for an already signed-in user: password AND a
 * fresh TOTP code, again. Used to unlock break-glass, which demands a
 * re-authentication no older than five minutes.
 *
 * The TOTP time step is burned in the SAME transaction as the caller's audit
 * write (AccountAuditHook), so a failed audit leaves the code unburned and
 * nothing committed. On success the caller issues a session token carrying
 * the re-authentication time; this module only proves the factors.
 *
 * An account without MFA cannot re-authenticate: break-glass needs both
 * factors, and there is no second factor to re-enter.
 */
export async function reauthenticate(
  userId: string,
  input: ReauthenticateInput,
  audit?: AccountAuditHook,
): Promise<ReauthenticateResult> {
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: {
      role: true,
      organizationId: true,
      passwordHash: true,
      mfaSecret: true,
      mfaEnabledAt: true,
      mfaLastTimeStep: true,
    },
  });

  if (!user) {
    await dummyVerify();
    return { ok: false, reason: "INVALID_CREDENTIALS" };
  }

  if (!(await verifyPassword(user.passwordHash, input.password))) {
    return { ok: false, reason: "INVALID_CREDENTIALS" };
  }

  if (user.mfaEnabledAt === null || user.mfaSecret === null) {
    return { ok: false, reason: "MFA_NOT_ENABLED" };
  }

  const verification = await verifyTotp({
    sealedSecret: user.mfaSecret,
    token: input.totp,
    lastAcceptedTimeStep: user.mfaLastTimeStep,
  });
  if (!verification.valid) {
    return { ok: false, reason: "INVALID_MFA_TOKEN" };
  }

  await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { id: userId },
      data: { mfaLastTimeStep: verification.timeStep },
    });
    await audit?.write(tx, { id: userId, role: user.role, organizationId: user.organizationId });
  }, audit?.transactionOptions);

  return { ok: true };
}

/**
 * Rehydrates the principal behind a verified session token.
 *
 * Role and organisation come from the database, not the cookie, so a
 * role change or a deletion takes effect on the very next request instead of
 * waiting for the token to expire.
 */
export async function loadPrincipal(params: {
  userId: string;
  mfaSatisfied: boolean;
}): Promise<Principal | null> {
  const user = await prisma.user.findUnique({
    where: { id: params.userId },
    select: {
      id: true,
      email: true,
      role: true,
      organizationId: true,
      mfaEnabledAt: true,
    },
  });

  if (!user) return null;

  return {
    id: user.id,
    email: user.email,
    role: user.role,
    organizationId: user.organizationId,
    mfaEnabled: user.mfaEnabledAt !== null,
    mfaSatisfied: params.mfaSatisfied,
  };
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "P2002"
  );
}
