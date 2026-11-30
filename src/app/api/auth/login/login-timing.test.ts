import { NextRequest } from "next/server";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { Role } from "@/generated/prisma/enums";
import { getKms } from "@/lib/crypto";
import { prisma } from "@/lib/db";
import { createChainFixture, type ChainFixture } from "@/test-support/chain-fixtures";

/**
 * Login timing equalisation, asserted by OPERATIONS, never by wall-clock time.
 *
 * Every login outcome that reaches the audit write must perform the same
 * CPU-bound work: one Argon2id evaluation and one KMS Ed25519 sign. A wrong
 * password on an org account signs a chained audit event; an unknown email
 * writes an unsigned unattributed event and must do a dummy sign instead.
 *
 * Runs the real route handler in-process against the dev Postgres. The
 * failure legs never touch cookies(), so no Next request scope is needed.
 * The argon2 binding is wrapped (not replaced) so its calls can be counted.
 */

vi.mock("@node-rs/argon2", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@node-rs/argon2")>();
  return { ...actual, hash: vi.fn(actual.hash), verify: vi.fn(actual.verify) };
});

const argon2 = await import("@node-rs/argon2");
const { hashPassword } = await import("@/lib/auth/password");
const { POST } = await import("./route");

const PASSWORD = "correct-horse-battery-staple";
const WRONG = "definitely-not-the-password";

let fixture: ChainFixture;
let orgUserEmail: string;

function loginRequest(email: string, password: string): NextRequest {
  return new NextRequest("http://localhost/api/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
}

/** Runs one login and counts the expensive operations it performed. */
async function profile(email: string, password: string) {
  const kmsSign = vi.spyOn(getKms(), "sign");
  vi.mocked(argon2.hash).mockClear();
  vi.mocked(argon2.verify).mockClear();

  const response = await POST(loginRequest(email, password));
  const ops = {
    argon2: vi.mocked(argon2.hash).mock.calls.length + vi.mocked(argon2.verify).mock.calls.length,
    kmsSign: kmsSign.mock.calls.length,
    // The signed payload is always a 32-byte digest, on both paths.
    signedDigestLengths: kmsSign.mock.calls.map(([, data]) => data.length),
  };
  kmsSign.mockRestore();

  return { status: response.status, body: await response.json(), ops };
}

beforeAll(async () => {
  fixture = await createChainFixture("login-timing");
  orgUserEmail = `login-timing-${crypto.randomUUID().slice(0, 8)}@medrec.test`;
  await prisma.user.create({
    data: {
      email: orgUserEmail,
      passwordHash: await hashPassword(PASSWORD),
      role: Role.DOCTOR,
      organizationId: fixture.organizationId,
    },
  });
});

afterAll(async () => {
  await prisma.user.deleteMany({ where: { email: orgUserEmail } });
  await fixture.teardown();
  await prisma.$disconnect();
});

describe("login: unknown email does the same work as a wrong password", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("both paths: one Argon2 evaluation, one KMS sign of a 32-byte digest, identical 401", async () => {
    const wrongPassword = await profile(orgUserEmail, WRONG);
    const unknownEmail = await profile(`nobody-${crypto.randomUUID()}@medrec.test`, WRONG);

    expect(wrongPassword.ops).toEqual({ argon2: 1, kmsSign: 1, signedDigestLengths: [32] });
    expect(unknownEmail.ops).toEqual(wrongPassword.ops);

    expect(unknownEmail.status).toBe(401);
    expect(unknownEmail).toEqual({ ...wrongPassword, ops: unknownEmail.ops });
  });

  it("the dummy sign is not stored: the unknown email still lands unsigned in the unattributed store", async () => {
    const before = await prisma.unattributedAuditEvent.count();
    const chainedBefore = await prisma.auditEvent.count();

    await profile(`nobody-${crypto.randomUUID()}@medrec.test`, WRONG);

    expect(await prisma.unattributedAuditEvent.count()).toBe(before + 1);
    expect(await prisma.auditEvent.count()).toBe(chainedBefore);
  });

  it("a patient (no organisation, unattributed event) also signs exactly once", async () => {
    const patient = await profile("patient@medrec.local", WRONG);
    expect(patient.status).toBe(401);
    expect(patient.ops).toEqual({ argon2: 1, kmsSign: 1, signedDigestLengths: [32] });
  });
});
