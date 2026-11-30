import { describe, expect, it } from "vitest";

import { RecordType, Role } from "@/generated/prisma/enums";

import { evaluate } from "./abac";
import {
  breakGlassAccessPolicy,
  breakGlassGrantPolicy,
  clinicalAccessPolicy,
  consentPolicy,
  POLICIES,
  treatmentRelationshipPolicy,
} from "./policies";
import type {
  AccessGrantFacts,
  Action,
  AuthzContext,
  ConsentFact,
  Purpose,
  Relationship,
  Resource,
  ResourceType,
} from "./types";

/**
 * Pure tests of the consent and break-glass policies and of the
 * clinical-access composite. No database: the facts resolveRelationship would
 * load are built by hand, with `asOf` as the injectable decision time, so
 * every boundary is exact to the millisecond.
 */

const T0 = new Date("2026-12-01T10:00:00.000Z");
const ms = (n: number) => new Date(T0.getTime() + n);
const MIN = 60_000;

const PATIENT = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const ORG = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const DOCTOR_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

function consent(overrides: Partial<ConsentFact> = {}): ConsentFact {
  return {
    id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    purposes: ["TREATMENT"],
    recordTypes: ["DIAGNOSIS"],
    validFrom: T0,
    validUntil: ms(60 * MIN),
    revoked: false,
    ...overrides,
  };
}

function ctx(params: {
  role?: Role;
  action?: Action;
  purpose?: Purpose;
  resourceType?: ResourceType;
  recordType?: RecordType | null;
  relationship?: Relationship;
  grants?: Partial<AccessGrantFacts> | null;
}): AuthzContext {
  const grants =
    params.grants === null || params.grants === undefined
      ? undefined
      : { asOf: T0, consents: [], breakGlass: [], ...params.grants };
  const relationship: Relationship = params.relationship ?? { type: "NONE", active: false };
  const resource: Resource = {
    type: params.resourceType ?? "MedicalRecord",
    patientId: PATIENT,
    organizationId: ORG,
    ...(params.recordType === null ? {} : { recordType: params.recordType ?? "DIAGNOSIS" }),
  };
  return {
    user: { id: DOCTOR_ID, role: params.role ?? Role.DOCTOR, organizationId: ORG },
    action: params.action ?? "read",
    resource,
    purpose: params.purpose ?? "TREATMENT",
    relationship: grants ? { ...relationship, grants } : relationship,
  };
}

describe("consent: activeness at the exact boundary (validFrom inclusive, validUntil exclusive)", () => {
  const facts = (asOf: Date) => ({ asOf, consents: [consent()] });

  it.each([
    ["1 ms before validFrom", -1, "DENY"],
    ["exactly validFrom", 0, "ALLOW"],
    ["1 ms before validUntil", 60 * MIN - 1, "ALLOW"],
    ["exactly validUntil", 60 * MIN, "DENY"],
    ["after validUntil", 60 * MIN + 1, "DENY"],
  ] as const)("%s -> %s", (_label, offset, expected) => {
    expect(evaluate(ctx({ grants: facts(ms(offset)) })).decision).toBe(expected);
  });
});

describe("consent: coverage", () => {
  it("allows an active consent for this purpose and record type, under policy consent", () => {
    const result = evaluate(ctx({ grants: { consents: [consent()] } }));
    expect(result).toMatchObject({ decision: "ALLOW", policy: "consent" });
  });

  it("denies a revoked consent", () => {
    const result = evaluate(ctx({ grants: { consents: [consent({ revoked: true })] } }));
    expect(result).toMatchObject({ decision: "DENY", policy: "consent" });
  });

  it("denies a not-yet-valid consent", () => {
    const result = evaluate(ctx({ grants: { consents: [consent({ validFrom: ms(1) })] } }));
    expect(result.decision).toBe("DENY");
  });

  it("denies the wrong purpose", () => {
    const result = evaluate(ctx({ purpose: "OPERATIONS", grants: { consents: [consent()] } }));
    expect(result).toMatchObject({ decision: "DENY", policy: "consent" });
  });

  it("denies the wrong record type", () => {
    const result = evaluate(ctx({ recordType: "LAB_RESULT", grants: { consents: [consent()] } }));
    expect(result).toMatchObject({ decision: "DENY", policy: "consent" });
  });

  it("a resource with no single record type needs a consent covering ALL types", () => {
    const partial = ctx({ action: "list", recordType: null, grants: { consents: [consent()] } });
    expect(evaluate(partial).decision).toBe("DENY");
    const all = ctx({
      action: "list",
      recordType: null,
      grants: { consents: [consent({ recordTypes: Object.values(RecordType) })] },
    });
    expect(evaluate(all).decision).toBe("ALLOW");
  });

  it.each(["create", "update", "export", "share", "delete"] as const)(
    "never permits %s",
    (action) => {
      const result = evaluate(ctx({ action, grants: { consents: [consent()] } }));
      expect(result.decision).toBe("DENY");
    },
  );

  it("picks a covering consent among several that do not cover", () => {
    const result = evaluate(
      ctx({
        grants: {
          consents: [
            consent({ id: "11111111-1111-4111-8111-000000000001", revoked: true }),
            consent({ id: "11111111-1111-4111-8111-000000000002", purposes: ["PAYMENT"] }),
            consent({ id: "11111111-1111-4111-8111-000000000003" }),
          ],
        },
      }),
    );
    expect(result.decision).toBe("ALLOW");
    expect(result.reason).toContain("11111111-1111-4111-8111-000000000003");
  });

  it("does not widen the RBAC ceiling: a lab tech with a consent still cannot read a MedicalRecord", () => {
    const result = evaluate(ctx({ role: Role.LAB_TECH, grants: { consents: [consent()] } }));
    expect(result).toMatchObject({ decision: "DENY", policy: "rbac-ceiling" });
  });

  it("a TREATMENT-only consent does not cover a RESEARCH request (denied)", () => {
    const result = evaluate(
      ctx({ purpose: "RESEARCH", grants: { consents: [consent({ purposes: ["TREATMENT"] })] } }),
    );
    expect(result.decision).toBe("DENY");
  });

  it("does not override research-deidentification: even a consent naming RESEARCH is denied on identified data", () => {
    // RESEARCH is not a storable ConsentPurpose (prisma enum), so this fact
    // can only be built by hand. It proves the combination, not the enum: the
    // consent arm WOULD allow, and deny-overrides still lets
    // research-deidentification decide.
    const context = ctx({
      purpose: "RESEARCH",
      grants: { consents: [consent({ purposes: ["TREATMENT", "RESEARCH"] })] },
    });
    expect(context.resource.deIdentified).toBeUndefined();

    expect(clinicalAccessPolicy.evaluate(context)).toMatchObject({
      decision: "ALLOW",
      policy: "consent",
    });

    expect(evaluate(context)).toMatchObject({
      decision: "DENY",
      policy: "research-deidentification",
    });
  });
});

describe("break-glass access", () => {
  const grant = { id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", grantedAt: T0, expiresAt: ms(30 * MIN), revoked: false };
  const emergency = (asOf: Date, overrides: Parameters<typeof ctx>[0] = {}) =>
    ctx({ purpose: "EMERGENCY", grants: { asOf, breakGlass: [grant] }, ...overrides });

  it.each([
    ["1 ms before grantedAt", -1, "DENY"],
    ["exactly grantedAt", 0, "ALLOW"],
    ["1 ms before expiresAt", 30 * MIN - 1, "ALLOW"],
    ["exactly expiresAt", 30 * MIN, "DENY"],
  ] as const)("%s -> %s", (_label, offset, expected) => {
    expect(evaluate(emergency(ms(offset))).decision).toBe(expected);
  });

  it("an allowed read is attributed to policy break-glass and names the grant", () => {
    const result = evaluate(emergency(T0));
    expect(result.policy).toBe("break-glass");
    expect(result.reason).toContain(`grant ${grant.id},`);
  });

  it("covers list and the patient profile (no record type needed)", () => {
    expect(evaluate(emergency(T0, { action: "list", recordType: null })).decision).toBe("ALLOW");
    expect(
      evaluate(emergency(T0, { resourceType: "PatientProfile", recordType: null })).decision,
    ).toBe("ALLOW");
  });

  it("denies a revoked grant", () => {
    const ctxRevoked = ctx({
      purpose: "EMERGENCY",
      grants: { breakGlass: [{ ...grant, revoked: true }] },
    });
    expect(evaluate(ctxRevoked)).toMatchObject({ decision: "DENY", policy: "break-glass" });
  });

  it("only works under EMERGENCY: the same grant does not open TREATMENT", () => {
    const result = evaluate(ctx({ purpose: "TREATMENT", grants: { breakGlass: [grant] } }));
    expect(result).toMatchObject({ decision: "DENY", policy: "treatment-relationship" });
  });

  it("DOCTOR only, even if a fact were somehow present for a nurse", () => {
    expect(breakGlassAccessPolicy.evaluate(emergency(T0, { role: Role.NURSE })).decision).toBe("DENY");
    expect(evaluate(emergency(T0, { role: Role.NURSE })).decision).toBe("DENY");
  });

  it("never permits create or amend under EMERGENCY", () => {
    expect(evaluate(emergency(T0, { action: "create" })).decision).toBe("DENY");
    expect(evaluate(emergency(T0, { action: "update" })).decision).toBe("DENY");
  });
});

describe("break-glass grants (the BreakGlassGrant resource)", () => {
  const grantCtx = (role: Role, action: Action, purpose: Purpose, extra: Partial<Resource> = {}) =>
    ({
      user: { id: DOCTOR_ID, role, organizationId: ORG },
      action,
      resource: { type: "BreakGlassGrant", organizationId: ORG, patientId: PATIENT, ...extra },
      purpose,
      relationship: { type: "NONE", active: false },
    }) satisfies AuthzContext;

  it("a doctor may open one under EMERGENCY", () => {
    expect(evaluate(grantCtx(Role.DOCTOR, "create", "EMERGENCY"))).toMatchObject({
      decision: "ALLOW",
      policy: "break-glass",
    });
  });

  it.each([Role.LAB_TECH, Role.PATIENT, Role.NURSE, Role.HOSPITAL_ADMIN, Role.RESEARCHER])(
    "%s may not open one",
    (role) => {
      expect(evaluate(grantCtx(role, "create", "EMERGENCY")).decision).toBe("DENY");
    },
  );

  it("requires purpose EMERGENCY and a named patient", () => {
    expect(evaluate(grantCtx(Role.DOCTOR, "create", "TREATMENT")).decision).toBe("DENY");
    expect(
      breakGlassGrantPolicy.evaluate(grantCtx(Role.DOCTOR, "create", "EMERGENCY", { patientId: undefined }))
        .decision,
    ).toBe("DENY");
  });

  it("only the owning doctor may end one", () => {
    expect(
      evaluate(grantCtx(Role.DOCTOR, "revoke", "EMERGENCY", { ownerUserId: DOCTOR_ID })).decision,
    ).toBe("ALLOW");
    expect(
      evaluate(
        grantCtx(Role.DOCTOR, "revoke", "EMERGENCY", {
          ownerUserId: "99999999-9999-4999-8999-999999999999",
        }),
      ).decision,
    ).toBe("DENY");
  });

  it("an org's own admin may list them under OPERATIONS; nobody else", () => {
    expect(evaluate(grantCtx(Role.HOSPITAL_ADMIN, "list", "OPERATIONS"))).toMatchObject({
      decision: "ALLOW",
      policy: "break-glass-review",
    });
    expect(
      evaluate(grantCtx(Role.HOSPITAL_ADMIN, "list", "OPERATIONS", { organizationId: PATIENT })).decision,
    ).toBe("DENY");
    expect(evaluate(grantCtx(Role.DOCTOR, "list", "OPERATIONS")).decision).toBe("DENY");
  });
});

describe("clinical-access is treatment-relationship when the subject holds no grants", () => {
  // Every combination the composite can be asked about, with no grant facts:
  // its result must equal treatment-relationship's exactly (decision, policy
  // id and reason), so existing ALLOW/DENY behaviour cannot have changed.
  const roles = [Role.DOCTOR, Role.NURSE, Role.LAB_TECH];
  const actions: Action[] = ["create", "read", "update", "delete", "list", "export", "share", "revoke"];
  const purposes: Purpose[] = ["TREATMENT", "PAYMENT", "OPERATIONS", "RESEARCH", "PATIENT_ACCESS", "EMERGENCY"];
  const resources: ResourceType[] = ["MedicalRecord", "PatientProfile", "LabResult"];
  const relationships: Relationship[] = [
    { type: "NONE", active: false },
    { type: "TREATING_PHYSICIAN", active: true },
    { type: "TREATING_PHYSICIAN", active: false },
    { type: "ASSIGNED_NURSE", active: true },
  ];

  it("identical results across the whole matrix", () => {
    let compared = 0;
    for (const role of roles)
      for (const action of actions)
        for (const purpose of purposes)
          for (const resourceType of resources)
            for (const relationship of relationships) {
              const context = ctx({ role, action, purpose, resourceType, relationship, grants: null });
              expect(clinicalAccessPolicy.appliesTo(context)).toBe(
                treatmentRelationshipPolicy.appliesTo(context),
              );
              if (!treatmentRelationshipPolicy.appliesTo(context)) continue;
              expect(clinicalAccessPolicy.evaluate(context)).toEqual(
                treatmentRelationshipPolicy.evaluate(context),
              );
              compared++;
            }
    expect(compared).toBeGreaterThan(500);
  });

  it("the full evaluator gives the same answer with the old policy set and the new one", () => {
    const legacy = POLICIES.map((policy) =>
      policy === clinicalAccessPolicy ? treatmentRelationshipPolicy : policy,
    ).filter((policy) => policy.id !== "consent-management" && policy.id !== "break-glass");
    for (const role of roles)
      for (const purpose of purposes)
        for (const relationship of relationships) {
          const context = ctx({ role, purpose, relationship, grants: null });
          expect(evaluate(context)).toEqual(evaluate(context, legacy));
        }
  });

  it("consent facts that do not apply leave the treatment ALLOW untouched", () => {
    const context = ctx({
      relationship: { type: "TREATING_PHYSICIAN", active: true },
      grants: { consents: [consent({ revoked: true })] },
    });
    expect(evaluate(context)).toMatchObject({ decision: "ALLOW", policy: "treatment-relationship" });
  });

  it("consentPolicy alone does not apply without consent facts", () => {
    expect(consentPolicy.appliesTo(ctx({ grants: null }))).toBe(false);
  });
});
