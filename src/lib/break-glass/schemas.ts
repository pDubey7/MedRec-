import { z } from "zod";

import { BreakGlassReason } from "@/generated/prisma/enums";

/**
 * POST /api/break-glass body. Strict.
 *
 * The justification is free text and MAY contain PHI. It is encrypted at
 * rest and never logged or audited; only its hash is (see service.ts).
 */
export const requestBreakGlassSchema = z
  .object({
    patientId: z.uuid(),
    reasonCategory: z.enum(BreakGlassReason),
    justification: z
      .string()
      .trim()
      .min(10, "Justification must be at least 10 characters")
      .max(2000, "Justification must be at most 2000 characters"),
  })
  .strict();

export type RequestBreakGlassInput = z.infer<typeof requestBreakGlassSchema>;

export const revokeBreakGlassSchema = z.object({}).strict();
