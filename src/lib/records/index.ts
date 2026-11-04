/**
 * Medical records.
 *
 * Note what this barrel does NOT export: any form of update or delete. That
 * omission is the append-only invariant (project invariant 7) expressed in the
 * module's public surface — see `service.ts` for the other three layers that
 * back it up.
 */
export {
  amendRecord,
  createRecord,
  getRecord,
  listVersions,
  RecordError,
  verifyStoredContentHash,
  type AmendRecordParams,
  type CreateRecordParams,
  type GetRecordParams,
} from "./service";

export {
  computeContentHash,
  contentHashPreimage,
  verifyContentHash,
  type ContentHashInput,
} from "./content-hash";

export {
  amendRecordSchema,
  clinicalPayloadSchema,
  createRecordSchema,
  prescriptionSchema,
  type AmendRecordInput,
  type ClinicalPayload,
  type CreateRecordInput,
  type Prescription,
} from "./schemas";

export type {
  AccessDecisionEvent,
  GetRecordResult,
  RecordActor,
  RecordMetadata,
} from "./types";
