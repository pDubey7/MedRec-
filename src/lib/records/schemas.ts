import { z } from "zod";

import { RecordType } from "@/generated/prisma/enums";

/**
 * The clinical payload — everything here is envelope-encrypted and never
 * appears in a queryable column.
 *
 * If a field would be useful to filter or join on, that is a signal it does
 * NOT belong in here: routing metadata lives in plaintext columns instead.
 */
export const prescriptionSchema = z.object({
  medication: z.string().min(1).max(200),
  doseMg: z.number().positive().finite(),
  frequency: z.string().max(120).optional(),
});

export const clinicalPayloadSchema = z
  .object({
    diagnosis: z.string().max(4000).optional(),
    prescriptions: z.array(prescriptionSchema).max(50).optional(),
    notes: z.string().max(20_000).optional(),
  })
  .refine(
    (payload) =>
      payload.diagnosis !== undefined ||
      payload.prescriptions !== undefined ||
      payload.notes !== undefined,
    "A clinical payload must carry at least one of diagnosis, prescriptions or notes",
  );

export type ClinicalPayload = z.infer<typeof clinicalPayloadSchema>;
export type Prescription = z.infer<typeof prescriptionSchema>;

export const createRecordSchema = z.object({
  patientId: z.uuid(),
  recordType: z.enum(RecordType),
  payload: clinicalPayloadSchema,
});

/**
 * An amendment supplies the FULL replacement payload, not a patch.
 *
 * That is deliberate: a patch implies mutation of something existing, and the
 * whole point is that nothing is mutated. Every version stands alone and is
 * independently decryptable.
 */
export const amendRecordSchema = z.object({
  payload: clinicalPayloadSchema,
  reason: z.string().min(1).max(500).optional(),
});

export type CreateRecordInput = z.infer<typeof createRecordSchema>;
export type AmendRecordInput = z.infer<typeof amendRecordSchema>;
