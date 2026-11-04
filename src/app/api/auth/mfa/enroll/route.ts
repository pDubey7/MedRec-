import { beginMfaEnrolment } from "@/lib/auth";
import { guard } from "@/lib/http/guard";
import { conflict, ok } from "@/lib/http/responses";

/**
 * POST /api/auth/mfa/enroll
 *
 * Returns the otpauth:// URL and a QR code for the authenticator app. The
 * plaintext seed is included here and nowhere else — the database only ever
 * holds its ciphertext. MFA is not enforced until /api/auth/mfa/activate
 * confirms the user can produce a valid code.
 */
export const POST = guard(
  { audit: { action: "MFA_ENROLL", successResult: "SUCCESS" } },
  async ({ principal }) => {
  const challenge = await beginMfaEnrolment(principal.id);

  if (!challenge) {
    return conflict(
      "MFA_ALREADY_ENABLED",
      "Multi-factor authentication is already active on this account",
    );
  }

  return ok({
    secret: challenge.secret,
    otpauthUrl: challenge.otpauthUrl,
    qrCodeDataUrl: challenge.qrCodeDataUrl,
  });
  },
);
