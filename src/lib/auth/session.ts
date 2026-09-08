import { jwtVerify, SignJWT, type JWTPayload } from "jose";
import type { Role } from "@/generated/prisma/enums";
import { env, isProduction } from "@/lib/env";

/**
 * Stateless sessions carried in a signed, httpOnly cookie.
 *
 * The token is deliberately short-lived and carries only what authorisation
 * needs to make a first-pass decision (subject, role, organisation). Anything
 * that can change mid-session — care relationships, consent — is read from the
 * database at request time, never trusted from the cookie.
 */
export const SESSION_COOKIE_NAME = "medrec_session";

const ISSUER = "medrec";
const AUDIENCE = "medrec:api";
const ALGORITHM = "HS256";

export interface SessionClaims {
  /** User id. */
  sub: string;
  role: Role;
  organizationId: string | null;
  /** Whether this session was established with a second factor. */
  amr: ReadonlyArray<"pwd" | "otp">;
  /** Token id, so a session can be pinned to a revocation list later. */
  jti: string;
}

function signingKey(): Uint8Array {
  return new TextEncoder().encode(env.SESSION_SECRET);
}

export async function issueSessionToken(claims: {
  userId: string;
  role: Role;
  organizationId: string | null;
  mfaSatisfied: boolean;
}): Promise<string> {
  const amr: Array<"pwd" | "otp"> = claims.mfaSatisfied
    ? ["pwd", "otp"]
    : ["pwd"];

  return new SignJWT({ role: claims.role, organizationId: claims.organizationId, amr })
    .setProtectedHeader({ alg: ALGORITHM, typ: "JWT" })
    .setSubject(claims.userId)
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setJti(crypto.randomUUID())
    .setIssuedAt()
    .setExpirationTime(`${env.SESSION_TTL_SECONDS}s`)
    .sign(signingKey());
}

/**
 * Verifies signature, issuer, audience and expiry, then narrows the payload.
 * Returns null for anything it cannot fully vouch for.
 */
export async function readSessionToken(
  token: string,
): Promise<SessionClaims | null> {
  try {
    const { payload } = await jwtVerify(token, signingKey(), {
      issuer: ISSUER,
      audience: AUDIENCE,
      algorithms: [ALGORITHM],
    });

    return toSessionClaims(payload);
  } catch {
    return null;
  }
}

function toSessionClaims(payload: JWTPayload): SessionClaims | null {
  const { sub, jti, role, organizationId, amr } = payload as JWTPayload & {
    role?: unknown;
    organizationId?: unknown;
    amr?: unknown;
  };

  if (typeof sub !== "string" || typeof jti !== "string") return null;
  if (typeof role !== "string") return null;
  if (organizationId !== null && typeof organizationId !== "string") return null;
  if (!Array.isArray(amr)) return null;

  return {
    sub,
    jti,
    role: role as Role,
    organizationId: organizationId ?? null,
    amr: amr.filter(
      (entry): entry is "pwd" | "otp" => entry === "pwd" || entry === "otp",
    ),
  };
}

/** Cookie attributes shared by the set and clear paths, so they cannot drift. */
export const sessionCookieOptions = {
  httpOnly: true,
  sameSite: "lax",
  secure: isProduction,
  path: "/",
} as const;

export function sessionCookie(token: string) {
  return {
    name: SESSION_COOKIE_NAME,
    value: token,
    ...sessionCookieOptions,
    maxAge: env.SESSION_TTL_SECONDS,
  };
}

export function clearedSessionCookie() {
  return {
    name: SESSION_COOKIE_NAME,
    value: "",
    ...sessionCookieOptions,
    maxAge: 0,
  };
}
