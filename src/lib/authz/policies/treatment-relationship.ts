import {
  allow,
  deny,
  type AuthzContext,
  type AuthzResult,
  type Relationship,
} from "../types";

import type { Policy } from "./types";

/**
 * The doctor–patient relationship policy — the platform's central rule.
 *
 * A clinician may reach a patient's clinical data only when BOTH hold:
 *
 *   1. purpose-of-use is TREATMENT, and
 *   2. an active care relationship links that clinician to that patient.
 *
 * This is what stops the classic insider-browsing failure: a doctor with a
 * perfectly valid role and a valid session still cannot open the chart of a
 * patient who is not theirs. Role alone never carries the decision.
 *
 * The relationship must be established from the database by the caller (see
 * `resolveRelationship`); it is never taken from the request.
 */

const CLINICAL_RESOURCES = new Set(["MedicalRecord", "PatientProfile", "LabResult"]);

const TREATING_RELATIONSHIPS = new Set<Relationship["type"]>([
  "TREATING_PHYSICIAN",
  "CONSULTING_PHYSICIAN",
  "ASSIGNED_NURSE",
  "ORDERING_PROVIDER",
]);

const CLINICAL_ROLES = new Set(["DOCTOR", "NURSE", "LAB_TECH"]);

export const treatmentRelationshipPolicy: Policy = {
  id: "treatment-relationship",
  description:
    "A clinician may access a patient's clinical data only for TREATMENT and only " +
    "while an active care relationship with that patient exists.",

  appliesTo(context: AuthzContext): boolean {
    return (
      CLINICAL_ROLES.has(context.user.role) &&
      CLINICAL_RESOURCES.has(context.resource.type) &&
      context.resource.patientId !== undefined
    );
  },

  evaluate(context: AuthzContext): AuthzResult {
    const { purpose, relationship } = context;

    if (purpose !== "TREATMENT") {
      return deny(
        "treatment-relationship",
        `Clinical access by a ${context.user.role} requires purpose TREATMENT; got ${purpose}.`,
      );
    }

    if (!TREATING_RELATIONSHIPS.has(relationship.type)) {
      return deny(
        "treatment-relationship",
        "No care relationship links this clinician to the patient.",
      );
    }

    if (!relationship.active) {
      return deny(
        "treatment-relationship",
        "The care relationship with this patient has ended.",
      );
    }

    return allow(
      "treatment-relationship",
      `Active ${relationship.type} relationship with the patient, for TREATMENT.`,
    );
  },
};
