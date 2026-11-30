import { beginMfaEnrolment } from "@/lib/auth";
import { accountChangeAudit } from "@/lib/http/account-audit";
import { guard } from "@/lib/http/guard";
import { conflict, ok } from "@/lib/http/responses";

/**
 * POST /api/auth/mfa/enroll
 *
 * Returns the otpauth:// URL and a QR code for the authenticator app. The
 * plaintext seed is included here and nowhere else — the database only ever
 * holds its ciphertext. MFA is not enforced until /api/auth/mfa/activate
 * confirms the user can produce a valid code.
 *
 * Audit: the MFA_ENROLL SUCCESS event is written in the SAME transaction as
 * the seed write. If it cannot be written the seed write rolls back (the
 * account is exactly as before) and the guard answers 503; a retry enrols
 * normally. Refusals and failures are still recorded by the guard.
 */
export const POST = guard(
  { audit: { action: "MFA_ENROLL", successResult: "SUCCESS" } },
  async ({ principal, audit }) => {
  // Throws AuditWriteError (-> 503 from the guard) with nothing committed.
  const challenge = await beginMfaEnrolment(
    principal.id,
    accountChangeAudit("MFA_ENROLL", audit),
  );

  if (!challenge) {
    return conflict(
      "MFA_ALREADY_ENABLED",
      "Multi-factor authentication is already active on this account",
    );
  }

  // The seed and its event have committed together.
  audit.markCommitted();

  return ok({
    secret: challenge.secret,
    otpauthUrl: challenge.otpauthUrl,
    qrCodeDataUrl: challenge.qrCodeDataUrl,
  });
  },
);
