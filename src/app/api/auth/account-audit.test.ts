import { NextRequest } from "next/server";
import { generate } from "otplib";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { Role } from "@/generated/prisma/enums";
import { issueSessionToken } from "@/lib/auth";
import { prisma } from "@/lib/db";
import { dumpAuditTables, withAuditWritesFailing } from "@/test-support/attacker";
import { createChainFixture, type ChainFixture } from "@/test-support/chain-fixtures";

/**
 * Account changes commit atomically with their audit event.
 *
 * For MFA enrol, MFA activate and register: with Postgres made to refuse
 * every audit insert (a real trigger, no mocks of the write path), the route
 * answers 503 and NOTHING about the account has changed. The same request
 * retried afterwards then succeeds with exactly one event.
 *
 * Runs the real route handlers in-process against the dev Postgres. Only
 * `next/headers` is replaced, by a cookie jar the test controls, because
 * there is no Next request scope here.
 */

const jar = vi.hoisted(() => ({
  token: null as string | null,
  set: [] as unknown[],
}));

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) => (jar.token ? { name, value: jar.token } : undefined),
    set: (...args: unknown[]) => {
      jar.set.push(args);
    },
  }),
}));

const { POST: enroll } = await import("./mfa/enroll/route");
const { POST: activate } = await import("./mfa/activate/route");
const { POST: registerRoute } = await import("./register/route");

const PASSWORD = "correct-horse-battery-staple";

let fixture: ChainFixture;
const createdEmails: string[] = [];

function post(path: string, body?: unknown): NextRequest {
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function signInAs(user: { id: string; role: Role; organizationId: string | null }) {
  jar.token = await issueSessionToken({
    userId: user.id,
    role: user.role,
    organizationId: user.organizationId,
    mfaSatisfied: false,
  });
}

async function newNurse() {
  const email = `acct-audit-${crypto.randomUUID().slice(0, 8)}@medrec.test`;
  createdEmails.push(email);
  return prisma.user.create({
    data: {
      email,
      passwordHash: "!test-fixture-no-login",
      role: Role.NURSE,
      organizationId: fixture.organizationId,
    },
    select: { id: true, role: true, organizationId: true },
  });
}

async function mfaState(userId: string) {
  return prisma.user.findUniqueOrThrow({
    where: { id: userId },
    select: { mfaSecret: true, mfaEnabledAt: true, mfaLastTimeStep: true },
  });
}

async function eventsFor(action: "MFA_ENROLL" | "MFA_ACTIVATE" | "ACCOUNT_REGISTER", userId: string) {
  const where = { action, targetId: userId };
  const [chained, unattributed] = await Promise.all([
    prisma.auditEvent.findMany({ where, select: { result: true, actorUserId: true, targetType: true } }),
    prisma.unattributedAuditEvent.findMany({
      where,
      select: { result: true, actorUserId: true, targetType: true },
    }),
  ]);
  return { chained, unattributed };
}

beforeAll(async () => {
  fixture = await createChainFixture("account-audit");
});

beforeEach(() => {
  jar.token = null;
  jar.set = [];
});

afterAll(async () => {
  await prisma.user.deleteMany({ where: { email: { in: createdEmails } } });
  await fixture.teardown();
  await prisma.$disconnect();
});

describe("MFA enrol: the seed write and its event commit together", () => {
  it("a failed audit write leaves no seed; the retry enrols with one event", async () => {
    const user = await newNurse();
    await signInAs(user);

    const failed = await withAuditWritesFailing(() => enroll(post("/api/auth/mfa/enroll")));
    expect(failed.status).toBe(503);
    expect((await failed.json()).error.code).toBe("AUDIT_UNAVAILABLE");
    // Nothing committed: no seed, and no event in either store.
    expect(await mfaState(user.id)).toEqual({ mfaSecret: null, mfaEnabledAt: null, mfaLastTimeStep: null });
    expect(await eventsFor("MFA_ENROLL", user.id)).toEqual({ chained: [], unattributed: [] });

    const retried = await enroll(post("/api/auth/mfa/enroll"));
    expect(retried.status).toBe(200);
    expect((await mfaState(user.id)).mfaSecret).not.toBeNull();
    expect(await eventsFor("MFA_ENROLL", user.id)).toEqual({
      chained: [{ result: "SUCCESS", actorUserId: user.id, targetType: "User" }],
      unattributed: [],
    });
  });

  it("a failed re-enrolment keeps the previous pending seed byte-identical", async () => {
    const user = await newNurse();
    await signInAs(user);
    expect((await enroll(post("/api/auth/mfa/enroll"))).status).toBe(200);
    const before = await mfaState(user.id);

    const failed = await withAuditWritesFailing(() => enroll(post("/api/auth/mfa/enroll")));
    expect(failed.status).toBe(503);
    expect(await mfaState(user.id)).toEqual(before);
  });
});

describe("MFA activate: enforcement and its event commit together", () => {
  it("a failed audit write leaves MFA un-enforced and the code unburned; the same code then activates", async () => {
    const user = await newNurse();
    await signInAs(user);
    const enrolled = await enroll(post("/api/auth/mfa/enroll"));
    const secret: string = (await enrolled.json()).data.secret;
    const totp = await generate({ strategy: "totp", secret, period: 30 });

    const failed = await withAuditWritesFailing(() => activate(post("/api/auth/mfa/activate", { totp })));
    expect(failed.status).toBe(503);
    expect((await failed.json()).error.code).toBe("AUDIT_UNAVAILABLE");
    const after = await mfaState(user.id);
    expect(after.mfaEnabledAt).toBeNull();
    expect(after.mfaLastTimeStep).toBeNull();
    expect(await eventsFor("MFA_ACTIVATE", user.id)).toEqual({ chained: [], unattributed: [] });

    // Not 409 NOT_ENROLLING, and not refused as a replayed code.
    const retried = await activate(post("/api/auth/mfa/activate", { totp }));
    expect(retried.status).toBe(200);
    expect((await mfaState(user.id)).mfaEnabledAt).not.toBeNull();
    expect(await eventsFor("MFA_ACTIVATE", user.id)).toEqual({
      chained: [{ result: "SUCCESS", actorUserId: user.id, targetType: "User" }],
      unattributed: [],
    });
  });
});

describe("register: the account and its event commit together", () => {
  async function registerOnce(email: string, role: Role, organizationId: string | null) {
    createdEmails.push(email);
    return registerRoute(
      post("/api/auth/register", { email, password: PASSWORD, role, organizationId }),
    );
  }

  it("a failed audit write creates no account and sets no cookie; the retry registers with one event", async () => {
    const email = `acct-reg-${crypto.randomUUID().slice(0, 8)}@medrec.test`;

    const failed = await withAuditWritesFailing(() =>
      registerOnce(email, Role.NURSE, fixture.organizationId),
    );
    expect(failed.status).toBe(503);
    expect((await failed.json()).error.code).toBe("AUDIT_UNAVAILABLE");
    expect(await prisma.user.findUnique({ where: { email } })).toBeNull();
    expect(jar.set).toEqual([]);

    // Not 409 EMAIL_TAKEN: the address was never taken.
    const retried = await registerOnce(email, Role.NURSE, fixture.organizationId);
    expect(retried.status).toBe(201);
    const user = await prisma.user.findUniqueOrThrow({ where: { email }, select: { id: true } });
    expect((await retried.json()).data.id).toBe(user.id);
    expect(jar.set).toHaveLength(1);

    // Chained in the new account's organisation; actor and target are the account.
    expect(await eventsFor("ACCOUNT_REGISTER", user.id)).toEqual({
      chained: [{ result: "SUCCESS", actorUserId: user.id, targetType: "User" }],
      unattributed: [],
    });
    const row = await prisma.auditEvent.findFirstOrThrow({
      where: { action: "ACCOUNT_REGISTER", targetId: user.id },
      select: { organizationId: true, actorRole: true, policy: true, reason: true },
    });
    expect(row).toEqual({
      organizationId: fixture.organizationId,
      actorRole: "NURSE",
      policy: "registration",
      reason: "Account created by self-service registration.",
    });

    // The email address is stored in no audit table.
    expect((await dumpAuditTables()).toLowerCase()).not.toContain(email.toLowerCase());
  });

  it("an org-less account (a patient) is audited to the unattributed store", async () => {
    const email = `acct-reg-patient-${crypto.randomUUID().slice(0, 8)}@medrec.test`;

    const failed = await withAuditWritesFailing(() => registerOnce(email, Role.PATIENT, null));
    expect(failed.status).toBe(503);
    expect(await prisma.user.findUnique({ where: { email } })).toBeNull();

    expect((await registerOnce(email, Role.PATIENT, null)).status).toBe(201);
    const user = await prisma.user.findUniqueOrThrow({ where: { email }, select: { id: true } });
    expect(await eventsFor("ACCOUNT_REGISTER", user.id)).toEqual({
      chained: [],
      unattributed: [{ result: "SUCCESS", actorUserId: user.id, targetType: "User" }],
    });
    expect((await dumpAuditTables()).toLowerCase()).not.toContain(email.toLowerCase());
  });

  it("a taken email is still 409 and writes no event", async () => {
    const email = `acct-reg-dupe-${crypto.randomUUID().slice(0, 8)}@medrec.test`;
    expect((await registerOnce(email, Role.NURSE, fixture.organizationId)).status).toBe(201);
    const user = await prisma.user.findUniqueOrThrow({ where: { email }, select: { id: true } });

    expect((await registerOnce(email, Role.NURSE, fixture.organizationId)).status).toBe(409);
    expect((await eventsFor("ACCOUNT_REGISTER", user.id)).chained).toHaveLength(1);
  });
});
