import { z } from "zod";

/**
 * Fail-fast environment parsing.
 *
 * Every secret the app needs is validated here, once, at module load. A
 * deployment that is missing a signing key or an encryption key crashes on
 * boot rather than silently falling back to a weak default.
 */
/**
 * Decoded byte length of a base64 string, or null if it is not valid base64.
 *
 * Computed arithmetically rather than via `Buffer`, because this module is
 * also loaded by the Edge-runtime middleware, where `Buffer` is absent.
 */
function base64ByteLength(value: string): number | null {
  if (value.length === 0 || value.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;

  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  return (value.length / 4) * 3 - padding;
}

const envSchema = z.object({
  DATABASE_URL: z.string().min(1, "DATABASE_URL is required"),

  SESSION_SECRET: z
    .string()
    .min(32, "SESSION_SECRET must be at least 32 characters"),

  SESSION_TTL_SECONDS: z.coerce.number().int().positive().default(900),

  /**
   * The single master (wrapping) key for the whole application: 32 raw bytes,
   * base64-encoded, for AES-256-GCM.
   *
   * Owned exclusively by `LocalKmsProvider`. Nothing outside `lib/crypto/kms`
   * should read it. It wraps data keys and signing keys; it never encrypts
   * application data directly.
   *
   * Formerly `MFA_ENCRYPTION_KEY` — same key, broader role, so previously
   * enrolled MFA secrets keep decrypting.
   */
  KMS_MASTER_KEY: z
    .string()
    .refine(
      (value) => base64ByteLength(value) === 32,
      "KMS_MASTER_KEY must be 32 bytes encoded as base64",
    ),

  /** Where LocalKmsProvider keeps wrapped signing keys in development. */
  KMS_KEYSTORE_PATH: z.string().min(1).default(".keystore/local-kms.json"),

  MFA_ISSUER: z.string().min(1).default("MedRec"),

  NODE_ENV: z
    .enum(["development", "test", "production"])
    .default("development"),
});

export type Env = z.infer<typeof envSchema>;

function loadEnv(): Env {
  const parsed = envSchema.safeParse(process.env);

  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((issue) => `  - ${issue.path.join(".") || "(root)"}: ${issue.message}`)
      .join("\n");
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }

  return parsed.data;
}

export const env: Env = loadEnv();

export const isProduction = env.NODE_ENV === "production";
