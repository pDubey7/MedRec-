import { z } from "zod";

import { ConsentPurpose, RecordType } from "@/generated/prisma/enums";

/**
 * Request bodies for the consent routes. Strict: unknown keys are rejected,
 * so a client cannot smuggle extra fields (e.g. a `grantedBy`) into a grant.
 */

const uuid = z.uuid();

function unique<T>(values: ReadonlyArray<T>): boolean {
  return new Set(values).size === values.length;
}

const isoInstant = z.iso.datetime({ offset: true }).transform((value) => new Date(value));

export const grantConsentSchema = z
  .object({
    /** Exactly one of: a named clinician, or a whole organisation. */
    grantee: z.union([
      z.object({ userId: uuid }).strict(),
      z.object({ organizationId: uuid }).strict(),
    ]),
    purposes: z
      .array(z.enum(ConsentPurpose))
      .min(1, "At least one purpose is required")
      .refine(unique, "Purposes must not repeat"),
    recordTypes: z
      .array(z.enum(RecordType))
      .min(1, "At least one record type is required")
      .refine(unique, "Record types must not repeat"),
    /** Defaults to the moment the grant is made. */
    validFrom: isoInstant.optional(),
    /** Required: there is no open-ended consent. Exclusive. */
    validUntil: isoInstant,
  })
  .strict()
  .refine(
    (body) => body.validFrom === undefined || body.validUntil > body.validFrom,
    { message: "validUntil must be after validFrom", path: ["validUntil"] },
  );

export type GrantConsentInput = z.output<typeof grantConsentSchema>;

/** The revoke route takes no body fields; an empty object (or none) only. */
export const revokeConsentSchema = z.object({}).strict();
