import { NextRequest, type NextResponse } from "next/server";
import { generate, generateSecret } from "otplib";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { OrganizationType, Role } from "@/generated/prisma/enums";
import { verifyAuditChain } from "@/lib/audit";
import { issueSessionToken, readSessionToken } from "@/lib/auth";
import { hashPassword } from "@/lib/auth/password";
import { verifyChain } from "@/lib/chain";
import { resetClock, setClock } from "@/lib/clock";
import { getKms } from "@/lib/crypto";
import { prisma } from "@/lib/db";
import { createRecord } from "@/lib/records";
import { dumpAuditTables, withAuditWritesFailing } from "@/test-support/attacker";
import { createChainFixture, type ChainFixture } from "@/test-support/chain-fixtures";
import { withSession } from "@/test-support/session-jar";

/**
 * Consent and break-glass, end to end, against the real Postgres.
 *
 * The real route handlers run in-process: guard(), the policies, the
 * services, the audit chain and the triggers are all real. Only
 * `next/headers` is replaced, by a per-request cookie jar
 * (test-support/session-jar), because there is no Next request scope here.
 * The decision-time clock (lib/clock) is injected to hit expiry boundaries
 * exactly; everything else uses real time.
 */

vi.mock("next/headers", async () => {
  const { cookieStore } = await import("@/test-support/session-jar");
  return { cookies: async () => cookieStore() };
});

const { POST: grantRoute, GET: listConsentsRoute } = await import(
  "./patients/[patientId]/consents/route"
);
const { POST: revokeRoute } = await import("./patients/[patientId]/consents/[consentId]/revoke/route");
const { GET: readRecordRoute } = await import("./records/[recordId]/route");
const { GET: listRecordsRoute } = await import("./records/route");
const { POST: breakGlassRoute } = await import("./break-glass/route");
const { POST: breakGlassRevokeRoute } = await import("./break-glass/[grantId]/revoke/route");
const { GET: reviewRoute } = await import("./organizations/[organizationId]/break-glass/route");
const { POST: reauthRoute } = await import("./auth/reauthenticate/route");

const PASSWORD = "correct-horse-battery-staple";
const MIN = 60_000;
const PHI_MARKER = `PHIMARKER-${crypto.randomUUID()}`;
const JUSTIFICATION = `${PHI_MARKER}: unconscious, suspected opioid overdose, known HIV positive`;

type User = { id: string; role: Role; organizationId: string | null };

let fixture: ChainFixture;
let orgB: string;
let patient: User;
let patientId: string;
let patient2Id: string;
let grantee: User;
let granteeSecret: string;
let otherOrgDoctor: User;
let nurse: User;
let labTech: User;
let adminA: User;
let adminB: User;
let diagnosisId: string;
let labResultId: string;
let patient2RecordId: string;
const extraUserIds: string[] = [];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function token(user: User, options: { mfa?: boolean; reauthAt?: Date } = {}) {
  return issueSessionToken({
    userId: user.id,
    role: user.role,
    organizationId: user.organizationId,
    mfaSatisfied: options.mfa ?? true,
    ...(options.reauthAt ? { reauthenticatedAt: options.reauthAt } : {}),
  });
}

type Handler<P> = (request: NextRequest, context: { params: Promise<P> }) => Promise<NextResponse>;

async function call<P>(
  handler: Handler<P>,
  params: P,
  options: { token: string | null; method?: string; path?: string; body?: unknown; purpose?: string },
) {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) headers["content-type"] = "application/json";
  if (options.purpose) headers["x-purpose-of-use"] = options.purpose;
  const request = new NextRequest(`http://localhost${options.path ?? "/"}`, {
    method: options.method ?? "GET",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const { result, jar } = await withSession(options.token, () =>
    handler(request, { params: Promise.resolve(params) }),
  );
  const text = await result.text();
  return { status: result.status, body: text ? JSON.parse(text) : null, text, jar };
}

async function readRecord(user: User | string, recordId: string, purpose: string) {
  const t = typeof user === "string" ? user : await token(user);
  return call(readRecordRoute, { recordId }, { token: t, path: `/api/records/${recordId}`, purpose });
}

async function grant(body: Record<string, unknown>, asPatient = patient) {
  return call(grantRoute, { patientId }, {
    token: await token(asPatient),
    method: "POST",
    path: `/api/patients/${patientId}/consents`,
    body,
  });
}

const inOneHour = () => new Date(Date.now() + 60 * MIN).toISOString();

async function grantToGrantee(extra: Record<string, unknown> = {}) {
  const res = await grant({
    grantee: { userId: grantee.id },
    purposes: ["TREATMENT"],
    recordTypes: ["DIAGNOSIS"],
    validUntil: inOneHour(),
    ...extra,
  });
  expect(res.status).toBe(201);
  return res.body.data.consent as { id: string; validFrom: string; validUntil: string };
}

async function revoke(consentId: string) {
  return call(revokeRoute, { patientId, consentId }, {
    token: await token(patient),
    method: "POST",
    path: `/api/patients/${patientId}/consents/${consentId}/revoke`,
  });
}

async function breakGlass(t: string, body: Record<string, unknown> = {}) {
  return call(breakGlassRoute, {}, {
    token: t,
    method: "POST",
    path: "/api/break-glass",
    body: { patientId, reasonCategory: "PATIENT_UNCONSCIOUS", justification: JUSTIFICATION, ...body },
  });
}

async function freshReauthToken(user: User = grantee, at: Date = new Date()) {
  return token(user, { reauthAt: at });
}

async function makeUser(role: Role, organizationId: string | null, mfaSecret?: string): Promise<User> {
  const user = await prisma.user.create({
    data: {
      email: `cbg-${role.toLowerCase()}-${crypto.randomUUID().slice(0, 8)}@medrec.test`,
      passwordHash: mfaSecret ? await hashPassword(PASSWORD) : "!test-fixture-no-login",
      role,
      organizationId,
      ...(mfaSecret
        ? { mfaSecret: await getKms().wrap(mfaSecret), mfaEnabledAt: new Date() }
        : {}),
    },
    select: { id: true, role: true, organizationId: true },
  });
  extraUserIds.push(user.id);
  return user;
}

/**
 * Ends every still-open grant, the only way the schema allows: by INSERTing
 * revocations. Keeps one test's grants from leaking into the next.
 */
async function revokeEverything() {
  await prisma.$executeRawUnsafe(`
    INSERT INTO consent_revocations (id, "consentId", "revokedBy", "revokedAt")
    SELECT gen_random_uuid(), g.id, g."grantedBy", now() FROM consent_grants g
    WHERE NOT EXISTS (SELECT 1 FROM consent_revocations r WHERE r."consentId" = g.id)
  `);
  await prisma.$executeRawUnsafe(`
    INSERT INTO break_glass_revocations (id, "grantId", "revokedBy", "revokedAt")
    SELECT gen_random_uuid(), g.id, g."doctorId", now() FROM break_glass_grants g
    WHERE NOT EXISTS (SELECT 1 FROM break_glass_revocations r WHERE r."grantId" = g.id)
  `);
}

async function truncateGrantTables() {
  await prisma.$executeRawUnsafe(
    'TRUNCATE TABLE "consent_revocations", "consent_grants", "break_glass_revocations", "break_glass_grants";',
  );
}

/** Every row of the consent and break-glass tables as JSON text (bytea as hex). */
async function dumpGrantTables(): Promise<string> {
  const rows = await prisma.$queryRaw<{ dump: string | null }[]>`
    SELECT concat_ws(E'\n',
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM consent_grants t),
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM consent_revocations t),
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM break_glass_grants t),
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM break_glass_revocations t)
    ) AS dump
  `;
  return rows[0]?.dump ?? "";
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

beforeAll(async () => {
  fixture = await createChainFixture("consent-bg");
  patientId = fixture.patientId;
  const profile = await prisma.patientProfile.findUniqueOrThrow({
    where: { id: patientId },
    select: { user: { select: { id: true, role: true, organizationId: true } } },
  });
  patient = profile.user;

  orgB = (
    await prisma.organization.create({
      data: {
        id: crypto.randomUUID(),
        name: `Test org B (consent-bg) ${crypto.randomUUID().slice(0, 8)}`,
        type: OrganizationType.CLINIC,
        publicKeyRef: await getKms().generateSigningKey(),
      },
    })
  ).id;

  granteeSecret = generateSecret();
  grantee = await makeUser(Role.DOCTOR, fixture.organizationId, granteeSecret);
  otherOrgDoctor = await makeUser(Role.DOCTOR, orgB);
  nurse = await makeUser(Role.NURSE, fixture.organizationId);
  labTech = await makeUser(Role.LAB_TECH, fixture.organizationId);
  adminA = await makeUser(Role.HOSPITAL_ADMIN, fixture.organizationId);
  adminB = await makeUser(Role.HOSPITAL_ADMIN, orgB);

  const patient2 = await makeUser(Role.PATIENT, null);
  patient2Id = (
    await prisma.patientProfile.create({
      data: {
        userId: patient2.id,
        mrn: `CBG-${crypto.randomUUID().slice(0, 8)}`,
        givenName: "Second",
        familyName: "Patient",
        dateOfBirth: new Date("1980-01-01"),
      },
    })
  ).id;

  diagnosisId = (
    await createRecord({
      actor: fixture.doctor,
      patientId,
      recordType: "DIAGNOSIS",
      payload: { diagnosis: "Type 2 diabetes mellitus" },
    })
  ).id;
  labResultId = (
    await createRecord({
      actor: fixture.doctor,
      patientId,
      recordType: "LAB_RESULT",
      payload: { notes: "HbA1c 58 mmol/mol" },
    })
  ).id;
  patient2RecordId = (
    await createRecord({
      actor: fixture.doctor,
      patientId: patient2Id,
      recordType: "DIAGNOSIS",
      payload: { diagnosis: "Asthma" },
    })
  ).id;
});

afterEach(() => {
  resetClock();
});

afterAll(async () => {
  resetClock();
  await truncateGrantTables();
  await fixture.teardown();
  await prisma.patientProfile.deleteMany({ where: { id: patient2Id } });
  await prisma.user.deleteMany({ where: { id: { in: extraUserIds } } });
  await prisma.organization.deleteMany({ where: { id: orgB } });
  await prisma.$disconnect();
});

// ---------------------------------------------------------------------------
// Consent
// ---------------------------------------------------------------------------

describe("consent: who may manage it", () => {
  it("a doctor cannot grant consent on a patient's behalf", async () => {
    const res = await grant(
      { grantee: { userId: grantee.id }, purposes: ["TREATMENT"], recordTypes: ["DIAGNOSIS"], validUntil: inOneHour() },
      grantee,
    );
    expect(res.status).toBe(403);
  });

  it("a patient cannot grant consent over another patient's record", async () => {
    const res = await call(grantRoute, { patientId: patient2Id }, {
      token: await token(patient),
      method: "POST",
      body: { grantee: { userId: grantee.id }, purposes: ["TREATMENT"], recordTypes: ["DIAGNOSIS"], validUntil: inOneHour() },
    });
    expect(res.status).toBe(403);
  });

  it("requires an MFA session", async () => {
    const res = await call(grantRoute, { patientId }, {
      token: await token(patient, { mfa: false }),
      method: "POST",
      body: { grantee: { userId: grantee.id }, purposes: ["TREATMENT"], recordTypes: ["DIAGNOSIS"], validUntil: inOneHour() },
    });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe("MFA_REQUIRED");
  });

  it.each([
    ["an unknown key", { extra: true }],
    ["no purposes", { purposes: [] }],
    ["EMERGENCY as a consent purpose", { purposes: ["EMERGENCY"] }],
    ["a repeated record type", { recordTypes: ["DIAGNOSIS", "DIAGNOSIS"] }],
    ["no validUntil", { validUntil: undefined }],
    ["both grantee kinds", "BOTH_GRANTEES"],
  ] as const)("rejects a body with %s (422, nothing written)", async (_label, rawPatch) => {
    const patch =
      rawPatch === "BOTH_GRANTEES"
        ? { grantee: { userId: grantee.id, organizationId: fixture.organizationId } }
        : rawPatch;
    const before = await prisma.consentGrant.count();
    const res = await grant({
      grantee: { userId: grantee.id },
      purposes: ["TREATMENT"],
      recordTypes: ["DIAGNOSIS"],
      validUntil: inOneHour(),
      ...patch,
    });
    expect(res.status).toBe(422);
    expect(await prisma.consentGrant.count()).toBe(before);
  });

  it("refuses a grantee who is not a clinician in an organisation", async () => {
    const res = await grant({
      grantee: { userId: adminA.id },
      purposes: ["TREATMENT"],
      recordTypes: ["DIAGNOSIS"],
      validUntil: inOneHour(),
    });
    expect(res.status).toBe(422);
    expect(res.body.error.code).toBe("GRANTEE_NOT_ELIGIBLE");
  });
});

describe("consent: an active consent allows, everything else denies", () => {
  afterEach(revokeEverything);

  it("without consent the grantee (no care relationship) is denied", async () => {
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(403);
  });

  it("grant -> the grantee reads the covered record, audited under policy consent", async () => {
    const consent = await grantToGrantee();

    // The grant's own event: chained in the grantee's org, SUCCESS.
    const grantEvent = await prisma.auditEvent.findFirstOrThrow({
      where: { action: "CONSENT_GRANT", targetId: consent.id },
    });
    expect(grantEvent).toMatchObject({
      organizationId: fixture.organizationId,
      actorUserId: patient.id,
      actorRole: "PATIENT",
      targetType: "Consent",
      result: "SUCCESS",
      purpose: "PATIENT_ACCESS",
      policy: "consent-management",
    });

    const res = await readRecord(grantee, diagnosisId, "TREATMENT");
    expect(res.status).toBe(200);
    expect(res.body.data.payload.diagnosis).toBe("Type 2 diabetes mellitus");
    const readEvent = await prisma.auditEvent.findFirstOrThrow({
      where: { action: "RECORD_READ", targetId: diagnosisId, actorUserId: grantee.id, result: "ALLOW" },
    });
    expect(readEvent.policy).toBe("consent");
    expect(readEvent.reason).toContain(consent.id);

    // Wrong record type, wrong purpose, wrong grantee, a list (needs all types).
    expect((await readRecord(grantee, labResultId, "TREATMENT")).status).toBe(403);
    expect((await readRecord(grantee, diagnosisId, "OPERATIONS")).status).toBe(403);
    expect((await readRecord(otherOrgDoctor, diagnosisId, "TREATMENT")).status).toBe(403);
    expect((await readRecord(nurse, diagnosisId, "TREATMENT")).status).toBe(403);
    const list = await call(listRecordsRoute, {}, {
      token: await token(grantee),
      path: `/api/records?patientId=${patientId}`,
      purpose: "TREATMENT",
    });
    expect(list.status).toBe(403);

    expect((await revoke(consent.id)).status).toBe(200);
  });

  it("exact expiry boundary (injected clock): validUntil - 1 ms allows, validUntil denies", async () => {
    const consent = await grantToGrantee();
    const until = new Date(consent.validUntil).getTime();

    setClock(new Date(until - 1));
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(200);
    setClock(new Date(until));
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(403);
    setClock(new Date(until + 60 * MIN));
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(403);

    resetClock();
    expect((await revoke(consent.id)).status).toBe(200);
  });

  it("not yet valid: denied until validFrom, allowed from validFrom exactly", async () => {
    const from = new Date(Date.now() + 10 * MIN);
    const consent = await grantToGrantee({
      validFrom: from.toISOString(),
      validUntil: new Date(from.getTime() + 10 * MIN).toISOString(),
    });
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(403);
    setClock(new Date(from.getTime() - 1));
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(403);
    setClock(from);
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(200);
    resetClock();
    expect((await revoke(consent.id)).status).toBe(200);
  });

  it("an organisation grantee: its nurse may read; its lab tech still may not (RBAC ceiling)", async () => {
    const res = await grant({
      grantee: { organizationId: fixture.organizationId },
      purposes: ["TREATMENT"],
      recordTypes: ["DIAGNOSIS"],
      validUntil: inOneHour(),
    });
    expect(res.status).toBe(201);
    expect((await readRecord(nurse, diagnosisId, "TREATMENT")).status).toBe(200);
    expect((await readRecord(labTech, diagnosisId, "TREATMENT")).status).toBe(403);
    // A doctor of a different organisation is not covered.
    expect((await readRecord(otherOrgDoctor, diagnosisId, "TREATMENT")).status).toBe(403);
    expect((await revoke(res.body.data.consent.id)).status).toBe(200);
    expect((await readRecord(nurse, diagnosisId, "TREATMENT")).status).toBe(403);
  });

  it("revoked: the very next request is denied; a second revoke is 409", async () => {
    const consent = await grantToGrantee();
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(200);

    const revoked = await revoke(consent.id);
    expect(revoked.status).toBe(200);
    expect(revoked.body.data.consent.status).toBe("REVOKED");
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(403);

    expect((await revoke(consent.id)).status).toBe(409);
    const events = await prisma.auditEvent.findMany({
      where: { action: "CONSENT_REVOKE", targetId: consent.id },
    });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ result: "SUCCESS", organizationId: fixture.organizationId });
  });

  it("the treating doctor is unaffected by consent state (existing behaviour)", async () => {
    const doctor: User = fixture.doctor;
    const res = await readRecord(doctor, diagnosisId, "TREATMENT");
    expect(res.status).toBe(200);
    expect(res.body.data.authz.policy).toBe("treatment-relationship");
  });

  it("the patient lists their consents with statuses", async () => {
    const res = await call(listConsentsRoute, { patientId }, { token: await token(patient) });
    expect(res.status).toBe(200);
    const statuses = new Set(res.body.data.consents.map((c: { status: string }) => c.status));
    expect(statuses.has("REVOKED")).toBe(true);
    // Another user may not list them.
    expect((await call(listConsentsRoute, { patientId }, { token: await token(grantee) })).status).toBe(403);
  });
});

describe("consent: a revoke racing concurrent reads (live, no mocks)", () => {
  afterEach(revokeEverything);

  it("after the revoke commits, no later read succeeds", async () => {
    const consent = await grantToGrantee();
    const granteeToken = await token(grantee);
    const eventsBefore = await prisma.auditEvent.count({
      where: { action: "RECORD_READ", actorUserId: grantee.id },
    });

    type Sample = { start: number; end: number; status: number };
    const samples: Sample[] = [];
    let revokeCommittedAt = Number.POSITIVE_INFINITY;
    let stopAt = Number.POSITIVE_INFINITY;

    const reader = async () => {
      while (performance.now() < stopAt) {
        const start = performance.now();
        const res = await readRecord(granteeToken, diagnosisId, "TREATMENT");
        samples.push({ start, end: performance.now(), status: res.status });
      }
    };
    const revoker = async () => {
      await new Promise((resolve) => setTimeout(resolve, 250));
      const res = await revoke(consent.id);
      // The response is built after the transaction committed.
      revokeCommittedAt = performance.now();
      expect(res.status).toBe(200);
      stopAt = revokeCommittedAt + 400;
    };

    await Promise.all([reader(), reader(), reader(), reader(), reader(), reader(), revoker()]);

    const before = samples.filter((s) => s.end < revokeCommittedAt);
    const after = samples.filter((s) => s.start > revokeCommittedAt);
    const overlapping = samples.filter((s) => s.start <= revokeCommittedAt && s.end >= revokeCommittedAt);

    // Sanity: the race actually happened on both sides.
    expect(before.some((s) => s.status === 200)).toBe(true);
    expect(after.length).toBeGreaterThan(5);
    // THE PROPERTY: every read that started after the commit was denied.
    expect(after.map((s) => s.status).filter((status) => status !== 403)).toEqual([]);
    // Nothing errored: only allow or deny, never 5xx.
    expect(samples.every((s) => s.status === 200 || s.status === 403)).toBe(true);

    // Every read wrote exactly one RECORD_READ event (ALLOW or DENY).
    const eventsAfter = await prisma.auditEvent.count({
      where: { action: "RECORD_READ", actorUserId: grantee.id },
    });
    expect(eventsAfter - eventsBefore).toBe(samples.length);
    const allows = await prisma.auditEvent.count({
      where: { action: "RECORD_READ", actorUserId: grantee.id, result: "ALLOW", reason: { contains: consent.id } },
    });
    expect(allows).toBe(samples.filter((s) => s.status === 200).length);

    process.stderr.write(
      `[race] ${samples.length} reads: ${before.length} finished before the revoke committed, ` +
        `${overlapping.length} in flight across it, ${after.length} started after (all 403)\n`,
    );
  });
});

// ---------------------------------------------------------------------------
// Re-authentication and break-glass
// ---------------------------------------------------------------------------

describe("re-authentication", () => {
  afterEach(revokeEverything);

  it("a failed audit write burns nothing and issues no session; the same code then succeeds", async () => {
    const totp = await generate({ strategy: "totp", secret: granteeSecret, period: 30 });
    const t = await token(grantee);

    const failed = await withAuditWritesFailing(() =>
      call(reauthRoute, {}, { token: t, method: "POST", body: { password: PASSWORD, totp } }),
    );
    expect(failed.status).toBe(503);
    expect(failed.jar.set).toEqual([]);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: grantee.id } })).mfaLastTimeStep).toBeNull();

    const ok = await call(reauthRoute, {}, { token: t, method: "POST", body: { password: PASSWORD, totp } });
    expect(ok.status).toBe(200);
    expect(ok.jar.set).toHaveLength(1);
    const claims = await readSessionToken(ok.jar.set[0]!.value);
    expect(claims?.reauthAt).toBeTypeOf("number");
    expect(claims?.amr).toContain("otp");

    // The new cookie unlocks break-glass end to end.
    const opened = await breakGlass(ok.jar.set[0]!.value);
    expect(opened.status).toBe(201);
    await call(breakGlassRevokeRoute, { grantId: opened.body.data.grant.id }, {
      token: ok.jar.set[0]!.value,
      method: "POST",
    });

    // Replay of the same code, and a wrong password, are refused.
    expect((await call(reauthRoute, {}, { token: t, method: "POST", body: { password: PASSWORD, totp } })).status).toBe(401);
    expect(
      (await call(reauthRoute, {}, { token: t, method: "POST", body: { password: "wrong-password-123", totp } })).status,
    ).toBe(401);
  });

  it("requires an MFA session", async () => {
    const res = await call(reauthRoute, {}, {
      token: await token(grantee, { mfa: false }),
      method: "POST",
      body: { password: PASSWORD, totp: "000000" },
    });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe("MFA_REQUIRED");
  });
});

describe("break-glass: who and when", () => {
  afterEach(revokeEverything);

  it("without a grant, EMERGENCY is still denied (fails closed as before)", async () => {
    expect((await readRecord(grantee, diagnosisId, "EMERGENCY")).status).toBe(403);
  });

  it("requires an MFA session", async () => {
    const res = await breakGlass(await token(grantee, { mfa: false, reauthAt: new Date() }));
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe("MFA_REQUIRED");
  });

  it("requires a re-authentication at all, and audits the refusal under break-glass", async () => {
    const grantsBefore = await prisma.breakGlassGrant.count({ where: { doctorId: grantee.id } });
    const res = await breakGlass(await token(grantee));
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe("REAUTH_REQUIRED");
    expect(await prisma.breakGlassGrant.count({ where: { doctorId: grantee.id } })).toBe(grantsBefore);
    const event = await prisma.auditEvent.findFirstOrThrow({
      where: { action: "BREAK_GLASS_GRANT", actorUserId: grantee.id, result: "DENY" },
      orderBy: { seq: "desc" },
    });
    expect(event.policy).toBe("break-glass");
  });

  it("stale re-authentication (5 min + 1 ms) is denied; exactly 5 min is accepted", async () => {
    const reauthAt = new Date();
    const t = await freshReauthToken(grantee, reauthAt);

    setClock(new Date(reauthAt.getTime() + 5 * MIN + 1));
    const stale = await breakGlass(t);
    expect(stale.status).toBe(401);
    expect(stale.body.error.code).toBe("REAUTH_REQUIRED");

    setClock(new Date(reauthAt.getTime() + 5 * MIN));
    const fresh = await breakGlass(t);
    expect(fresh.status).toBe(201);
    await call(breakGlassRevokeRoute, { grantId: fresh.body.data.grant.id }, { token: t, method: "POST" });
  });

  it.each([
    ["a lab tech", () => labTech],
    ["a patient", () => patient],
    ["a nurse", () => nurse],
    ["an administrator", () => adminA],
  ])("%s cannot invoke it", async (_label, who) => {
    const before = await prisma.breakGlassGrant.count();
    const res = await breakGlass(await freshReauthToken(who()));
    expect(res.status).toBe(403);
    expect(await prisma.breakGlassGrant.count()).toBe(before);
  });

  it("rejects an invalid body (strict)", async () => {
    const t = await freshReauthToken();
    expect((await breakGlass(t, { reasonCategory: "BORED" })).status).toBe(422);
    expect((await breakGlass(t, { justification: "short" })).status).toBe(422);
    expect((await breakGlass(t, { extra: 1 })).status).toBe(422);
  });
});

describe("break-glass: the grant and reads under it", () => {
  beforeAll(revokeEverything);
  afterAll(revokeEverything);

  let grantId: string;
  let grantedAt: number;
  let expiresAt: number;
  let doctorToken: string;

  it("opens a 30-minute grant; the response and the audit event carry no justification", async () => {
    doctorToken = await freshReauthToken();
    const res = await breakGlass(doctorToken);
    expect(res.status).toBe(201);
    expect(res.text).not.toContain(PHI_MARKER);
    const g = res.body.data.grant;
    grantId = g.id;
    grantedAt = new Date(g.grantedAt).getTime();
    expiresAt = new Date(g.expiresAt).getTime();
    expect(expiresAt - grantedAt).toBe(30 * MIN);

    const event = await prisma.auditEvent.findFirstOrThrow({
      where: { action: "BREAK_GLASS_GRANT", targetId: grantId },
    });
    expect(event).toMatchObject({
      result: "SUCCESS",
      purpose: "EMERGENCY",
      policy: "break-glass",
      targetType: "BreakGlassGrant",
      organizationId: fixture.organizationId,
    });
    expect(event.reason).toContain("category=PATIENT_UNCONSCIOUS");
    expect(event.reason).toContain(`justification-sha256=${g.justificationHash}`);

    // Stored encrypted: the row holds ciphertext, never the plaintext.
    const row = await prisma.breakGlassGrant.findUniqueOrThrow({ where: { id: grantId } });
    expect(Buffer.from(row.justificationCiphertext).toString("utf8")).not.toContain(PHI_MARKER);
  });

  it("every EMERGENCY read is its own loud ALLOW event (policy break-glass)", async () => {
    const first = await readRecord(doctorToken, diagnosisId, "EMERGENCY");
    const second = await readRecord(doctorToken, labResultId, "EMERGENCY");
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    const events = await prisma.auditEvent.findMany({
      where: { action: "RECORD_READ", actorUserId: grantee.id, policy: "break-glass", result: "ALLOW" },
      orderBy: { seq: "asc" },
    });
    expect(events).toHaveLength(2);
    expect(new Set(events.map((e) => e.id)).size).toBe(2);
    for (const e of events) {
      expect(e.purpose).toBe("EMERGENCY");
      expect(e.reason).toContain(`BREAK-GLASS emergency access under grant ${grantId},`);
    }
  });

  it("covers EMERGENCY only: the same doctor under TREATMENT is still denied", async () => {
    expect((await readRecord(doctorToken, diagnosisId, "TREATMENT")).status).toBe(403);
  });

  it("is single-patient: another patient's record is denied", async () => {
    expect((await readRecord(doctorToken, patient2RecordId, "EMERGENCY")).status).toBe(403);
  });

  it("is single-doctor: another doctor cannot ride on it", async () => {
    expect((await readRecord(otherOrgDoctor, diagnosisId, "EMERGENCY")).status).toBe(403);
  });

  it("expires on time (injected clock): expiresAt - 1 ms allows, expiresAt denies", async () => {
    setClock(new Date(expiresAt - 1));
    expect((await readRecord(doctorToken, diagnosisId, "EMERGENCY")).status).toBe(200);
    setClock(new Date(expiresAt));
    expect((await readRecord(doctorToken, diagnosisId, "EMERGENCY")).status).toBe(403);
    resetClock();
    // End it now so the next test starts with no open grant.
    const ended = await call(breakGlassRevokeRoute, { grantId }, { token: doctorToken, method: "POST" });
    expect(ended.status).toBe(200);
  });

  it("early revoke: only by its doctor; the next read is denied", async () => {
    const t = await freshReauthToken();
    const opened = await breakGlass(t);
    const id = opened.body.data.grant.id;
    expect((await readRecord(t, diagnosisId, "EMERGENCY")).status).toBe(200);

    const otherDoctorAttempt = await call(breakGlassRevokeRoute, { grantId: id }, {
      token: await token(otherOrgDoctor),
      method: "POST",
    });
    expect(otherDoctorAttempt.status).toBe(403);

    const ended = await call(breakGlassRevokeRoute, { grantId: id }, { token: t, method: "POST" });
    expect(ended.status).toBe(200);
    expect(ended.body.data.grant.status).toBe("REVOKED");
    expect((await readRecord(t, diagnosisId, "EMERGENCY")).status).toBe(403);
    expect((await call(breakGlassRevokeRoute, { grantId: id }, { token: t, method: "POST" })).status).toBe(409);
    // Every attempt is audited: the other doctor's DENY, the SUCCESS, the 409's FAILURE.
    const revokeEvents = await prisma.auditEvent.findMany({
      where: { action: "BREAK_GLASS_REVOKE", targetId: id },
      orderBy: { seq: "asc" },
      select: { result: true, actorUserId: true },
    });
    expect(revokeEvents).toEqual([
      { result: "DENY", actorUserId: otherOrgDoctor.id },
      { result: "SUCCESS", actorUserId: grantee.id },
      { result: "FAILURE", actorUserId: grantee.id },
    ]);
  });

  it("the org's admin reviews grants (PHI-free); other admins and doctors cannot", async () => {
    const res = await call(reviewRoute, { organizationId: fixture.organizationId }, {
      token: await token(adminA, { mfa: false }),
    });
    expect(res.status).toBe(200);
    expect(res.text).not.toContain(PHI_MARKER);
    expect(res.text).not.toContain("justificationCiphertext");
    const entry = res.body.data.grants.find((g: { id: string }) => g.id === grantId);
    expect(entry).toMatchObject({ doctorId: grantee.id, patientId, reasonCategory: "PATIENT_UNCONSCIOUS" });
    expect(entry.readsUnderGrant).toBe(3);
    expect(Object.keys(entry)).not.toContain("justification");

    expect((await call(reviewRoute, { organizationId: fixture.organizationId }, { token: await token(adminB) })).status).toBe(403);
    expect((await call(reviewRoute, { organizationId: fixture.organizationId }, { token: await token(grantee) })).status).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// Fail-closed
// ---------------------------------------------------------------------------

describe("fail-closed: a refused audit write rolls everything back and releases nothing", () => {
  afterEach(revokeEverything);

  it("consent grant: 503, no consent row", async () => {
    const before = await prisma.consentGrant.count();
    const res = await withAuditWritesFailing(() =>
      grant({ grantee: { userId: grantee.id }, purposes: ["TREATMENT"], recordTypes: ["DIAGNOSIS"], validUntil: inOneHour() }),
    );
    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe("AUDIT_UNAVAILABLE");
    expect(await prisma.consentGrant.count()).toBe(before);
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(403);
  });

  it("consent revoke: 503, no revocation row, the consent stays in force", async () => {
    const consent = await grantToGrantee();
    const res = await withAuditWritesFailing(() => revoke(consent.id));
    expect(res.status).toBe(503);
    expect(await prisma.consentRevocation.count({ where: { consentId: consent.id } })).toBe(0);
    expect((await readRecord(grantee, diagnosisId, "TREATMENT")).status).toBe(200);

    // A read under a consent while audit is down: 503 and no payload.
    const blocked = await withAuditWritesFailing(() => readRecord(grantee, diagnosisId, "TREATMENT"));
    expect(blocked.status).toBe(503);
    expect(blocked.text).not.toContain("diabetes");

    expect((await revoke(consent.id)).status).toBe(200);
  });

  it("break-glass grant: 503, no grant row, EMERGENCY still denied", async () => {
    const before = await prisma.breakGlassGrant.count();
    const t = await freshReauthToken();
    const res = await withAuditWritesFailing(() => breakGlass(t));
    expect(res.status).toBe(503);
    expect(res.text).not.toContain(PHI_MARKER);
    expect(await prisma.breakGlassGrant.count()).toBe(before);
    expect((await readRecord(t, diagnosisId, "EMERGENCY")).status).toBe(403);
  });

  it("break-glass read: 503 and no clinical data; revoke: 503 and the grant stays", async () => {
    const t = await freshReauthToken();
    const opened = await breakGlass(t);
    expect(opened.status).toBe(201);
    const id = opened.body.data.grant.id;

    const read = await withAuditWritesFailing(() => readRecord(t, diagnosisId, "EMERGENCY"));
    expect(read.status).toBe(503);
    expect(read.text).not.toContain("diabetes");

    const ended = await withAuditWritesFailing(() =>
      call(breakGlassRevokeRoute, { grantId: id }, { token: t, method: "POST" }),
    );
    expect(ended.status).toBe(503);
    expect(await prisma.breakGlassRevocation.count({ where: { grantId: id } })).toBe(0);

    expect((await call(breakGlassRevokeRoute, { grantId: id }, { token: t, method: "POST" })).status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
// Storage-layer guarantees
// ---------------------------------------------------------------------------

describe("append-only triggers: raw SQL cannot UPDATE or DELETE grants", () => {
  const cases = [
    ["consent_grants", `UPDATE consent_grants SET "validUntil" = now() + interval '10 years'`],
    ["consent_grants", "DELETE FROM consent_grants"],
    ["consent_revocations", `UPDATE consent_revocations SET "revokedAt" = now()`],
    ["consent_revocations", "DELETE FROM consent_revocations"],
    ["break_glass_grants", `UPDATE break_glass_grants SET "expiresAt" = "expiresAt"`],
    ["break_glass_grants", "DELETE FROM break_glass_grants"],
    ["break_glass_revocations", `UPDATE break_glass_revocations SET "revokedAt" = now()`],
    ["break_glass_revocations", "DELETE FROM break_glass_revocations"],
  ] as const;

  it.each(cases)("%s: %s is refused", async (table, sql) => {
    const before = await prisma.$queryRawUnsafe<{ n: number }[]>(`SELECT count(*)::int AS n FROM ${table}`);
    expect(before[0]!.n).toBeGreaterThan(0);
    await expect(prisma.$executeRawUnsafe(sql)).rejects.toThrow(/append-only/);
    const after = await prisma.$queryRawUnsafe<{ n: number }[]>(`SELECT count(*)::int AS n FROM ${table}`);
    expect(after[0]!.n).toBe(before[0]!.n);
  });

  it("CHECK: a break-glass row longer than 30 minutes cannot be inserted", async () => {
    await expect(
      prisma.$executeRawUnsafe(`
        INSERT INTO break_glass_grants (id, "doctorId", "organizationId", "patientId", "reasonCategory",
          "justificationCiphertext", "justificationWrappedDek", "justificationIv", "justificationAuthTag",
          "justificationHash", "reauthenticatedAt", "grantedAt", "expiresAt")
        VALUES (gen_random_uuid(), '${grantee.id}', '${fixture.organizationId}', '${patientId}', 'OTHER',
          '\\x01', '\\x01', decode(repeat('00', 12), 'hex'), decode(repeat('00', 16), 'hex'),
          repeat('a', 64), now(), now(), now() + interval '31 minutes')
      `),
    ).rejects.toThrow(/break_glass_grants_lifetime_bounded/);
  });
});

describe("PHI and integrity at the end", () => {
  it("the justification marker appears in no audit table and no consent/break-glass table", async () => {
    const dump = (await dumpAuditTables()) + "\n" + (await dumpGrantTables());
    expect(dump.length).toBeGreaterThan(1000);
    expect(dump).not.toContain(PHI_MARKER);
    expect(dump).not.toContain(Buffer.from(PHI_MARKER, "utf8").toString("hex"));
    expect(dump.toLowerCase()).not.toContain("overdose");
  });

  it("the record chain and every audit chain still verify", async () => {
    expect((await verifyChain(fixture.organizationId)).valid).toBe(true);
    const a = await verifyAuditChain(fixture.organizationId);
    expect(a.firstBrokenEvent).toBeNull();
    expect(a.valid).toBe(true);
    expect(a.length).toBeGreaterThan(50);
    expect((await verifyAuditChain(orgB)).valid).toBe(true);
  });
});
