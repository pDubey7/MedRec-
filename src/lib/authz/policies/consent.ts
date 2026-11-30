import { RecordType } from "@/generated/prisma/enums";

import {
  allow,
  deny,
  type Action,
  type AuthzContext,
  type AuthzResult,
  type ConsentFact,
} from "../types";

import type { Policy } from "./types";

/**
 * Patient consent: route (b) to a patient's clinical data.
 *
 * A consent is ACTIVE at the decision time `asOf` iff
 *
 *     validFrom <= asOf < validUntil   and   it has not been revoked.
 *
 * (validUntil is EXCLUSIVE: at the stated instant the consent has ended.)
 * It COVERS a request iff, additionally:
 *
 *   - the request's purpose is one of the consent's purposes,
 *   - the record type is one of the consent's types; a resource with no
 *     single record type (a record list, the patient profile) reveals every
 *     type, so it is covered only by a consent naming ALL record types,
 *   - the action is a read or a list. Consent never lets anyone create,
 *     amend, export or share.
 *
 * The grantee match (this user, or this user's organisation) was made by
 * `resolveRelationship`, which only loads consents naming the subject. This
 * policy is NOT in POLICIES on its own: it is one arm of `clinical-access`,
 * because under deny-overrides a standalone ALLOW could never outvote the
 * treatment-relationship denial. The RBAC ceiling and research policy still
 * apply on top, so consent cannot widen a role's capabilities.
 *
 * Pure: activeness is computed here from the loaded facts and `asOf`, never
 * by a background job.
 */

const CONSENT_ACTIONS = new Set<Action>(["read", "list"]);

const ALL_RECORD_TYPES = Object.values(RecordType);

export function isConsentActive(consent: ConsentFact, asOf: Date): boolean {
  const t = asOf.getTime();
  return (
    !consent.revoked &&
    consent.validFrom.getTime() <= t &&
    t < consent.validUntil.getTime()
  );
}

function coversRecordType(consent: ConsentFact, context: AuthzContext): boolean {
  const { recordType } = context.resource;
  if (recordType !== undefined) return consent.recordTypes.includes(recordType);
  return ALL_RECORD_TYPES.every((type) => consent.recordTypes.includes(type));
}

export const consentPolicy: Policy = {
  id: "consent",
  description:
    "A clinician named in an active patient consent may read the covered record types for the covered purposes.",

  appliesTo(context: AuthzContext): boolean {
    return (context.relationship.grants?.consents.length ?? 0) > 0;
  },

  evaluate(context: AuthzContext): AuthzResult {
    const grants = context.relationship.grants;
    if (!grants || grants.consents.length === 0) {
      return deny("consent", "No consent names this grantee for this patient.");
    }

    if (!CONSENT_ACTIONS.has(context.action)) {
      return deny("consent", `Consent does not permit ${context.action}.`);
    }

    const active = grants.consents.filter((consent) => isConsentActive(consent, grants.asOf));
    if (active.length === 0) {
      return deny("consent", "No consent for this grantee is active at decision time.");
    }

    const forPurpose = active.filter((consent) => consent.purposes.includes(context.purpose));
    if (forPurpose.length === 0) {
      return deny("consent", `No active consent covers purpose ${context.purpose}.`);
    }

    const covering = forPurpose.find((consent) => coversRecordType(consent, context));
    if (!covering) {
      return deny(
        "consent",
        `No active consent covers record type ${context.resource.recordType ?? "(all types)"}.`,
      );
    }

    return allow(
      "consent",
      `Active patient consent ${covering.id} covers ${context.purpose} access to ` +
        `${context.resource.recordType ?? "all record types"}.`,
    );
  },
};
