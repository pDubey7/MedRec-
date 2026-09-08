import { generateSecret, generateURI, verify } from "otplib";
import QRCode from "qrcode";

import { getKms } from "@/lib/crypto";
import { env } from "@/lib/env";

/**
 * TOTP (RFC 6238) enrolment and verification.
 *
 * The plaintext seed is returned exactly once, at enrolment, so the user can
 * load it into an authenticator app. Everything persisted afterwards is
 * ciphertext produced by the KMS.
 *
 * A TOTP seed is ~32 bytes, so it is wrapped directly with `kms.wrap` rather
 * than going through envelope encryption — a per-record data key would add a
 * layer of indirection and no security for a payload this small. The wrapped
 * form is byte-compatible with the ciphertext this module wrote before
 * `lib/crypto` existed, so already-enrolled users are unaffected.
 */

/** 30-second steps, 6 digits, SHA-1: the profile every authenticator app supports. */
const PERIOD_SECONDS = 30;

/**
 * Accept codes one step either side of now, to absorb clock drift between the
 * server and the user's phone. Expressed in seconds, as otplib v13 expects.
 */
const EPOCH_TOLERANCE_SECONDS = PERIOD_SECONDS;

export interface EnrolmentChallenge {
  /** Plaintext base32 seed — shown to the user once, never stored as-is. */
  secret: string;
  /** KMS-wrapped seed, to persist in `User.mfaSecret`. */
  sealedSecret: string;
  /** otpauth:// URI for manual entry. */
  otpauthUrl: string;
  /** The same URI rendered as a data-URI PNG, for display as a QR code. */
  qrCodeDataUrl: string;
}

export async function createEnrolmentChallenge(
  accountLabel: string,
): Promise<EnrolmentChallenge> {
  const secret = generateSecret();

  const otpauthUrl = generateURI({
    strategy: "totp",
    issuer: env.MFA_ISSUER,
    label: accountLabel,
    secret,
    period: PERIOD_SECONDS,
  });

  return {
    secret,
    sealedSecret: await getKms().wrap(secret),
    otpauthUrl,
    qrCodeDataUrl: await QRCode.toDataURL(otpauthUrl),
  };
}

export interface TotpVerification {
  valid: boolean;
  /**
   * RFC 6238 time step the code matched. Persist it and pass it back as
   * `lastAcceptedTimeStep` so the same code cannot be replayed inside its
   * validity window.
   */
  timeStep?: number;
}

export async function verifyTotp(params: {
  sealedSecret: string;
  token: string;
  lastAcceptedTimeStep?: number | null;
}): Promise<TotpVerification> {
  let secret: string;
  try {
    secret = (await getKms().unwrap(params.sealedSecret)).toString("utf8");
  } catch {
    // Ciphertext that will not unwrap (wrong key, tampered row) is treated as
    // a failed verification rather than a crash.
    return { valid: false };
  }

  const result = await verify({
    strategy: "totp",
    secret,
    token: params.token,
    period: PERIOD_SECONDS,
    epochTolerance: EPOCH_TOLERANCE_SECONDS,
    // Rejects any code whose time step was already spent.
    ...(typeof params.lastAcceptedTimeStep === "number"
      ? { afterTimeStep: params.lastAcceptedTimeStep }
      : {}),
  });

  if (!result.valid) {
    return { valid: false };
  }

  return { valid: true, timeStep: matchedTimeStep(result) };
}

/**
 * `verify` is typed as a TOTP-or-HOTP union, and only the TOTP arm carries a
 * time step. We always pass `strategy: "totp"`, so this narrows rather than
 * casts.
 */
function matchedTimeStep(result: object): number | undefined {
  return "timeStep" in result && typeof result.timeStep === "number"
    ? result.timeStep
    : undefined;
}

/** A 6-digit numeric code, the only shape we ever pass to the verifier. */
export function isWellFormedTotpToken(token: string): boolean {
  return /^\d{6}$/.test(token);
}
