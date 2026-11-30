import { z } from "zod";

import { Role } from "@/generated/prisma/enums";

/**
 * Every request body crossing the authentication boundary is parsed here
 * first. Route handlers never touch an unvalidated field.
 */

export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .pipe(z.email("A valid email address is required"))
  .pipe(z.string().max(320));

/**
 * Length is the control that matters most; a 12-character floor with no
 * composition rules follows current NIST guidance.
 */
export const passwordSchema = z
  .string()
  .min(12, "Password must be at least 12 characters")
  .max(256, "Password must be at most 256 characters");

export const totpTokenSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/, "Authenticator code must be 6 digits");

export const registerSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
  role: z.enum(Role),
  organizationId: z.uuid().nullish(),
});

export const loginSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
  /** Omitted on the first leg of an MFA login; required on the second. */
  totp: totpTokenSchema.optional(),
});

export const mfaActivateSchema = z.object({
  totp: totpTokenSchema,
});

/** Mid-session step-up: both factors again, for break-glass. */
export const reauthenticateSchema = z
  .object({
    password: passwordSchema,
    totp: totpTokenSchema,
  })
  .strict();

export type ReauthenticateInput = z.infer<typeof reauthenticateSchema>;
export type RegisterInput = z.infer<typeof registerSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
export type MfaActivateInput = z.infer<typeof mfaActivateSchema>;
