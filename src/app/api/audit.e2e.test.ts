import { generate } from "otplib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { issueSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth";
import { hashPassword } from "@/lib/auth/password";
import { prisma } from "@/lib/db";
import { dumpAuditTables, withAuditWritesFailing } from "@/test-support/attacker";
import { truncateAuditTables, truncateRecordTables } from "@/test-support/chain-fixtures";

/**
 * HTTP-level audit wiring, against a RUNNING server and the real dev
 * Postgres. Opt-in:
 *
 *   npm run dev                         # in another terminal
 *   MEDREC_E2E_BASE_URL=http://localhost:3000 npx vitest run src/app/api/audit.e2e.test.ts
 *
 * Without MEDREC_E2E_BASE_URL the suite is skipped, so `npm test` does not
 * need a server.
 *
 * The server signs with the DEV KMS and the seeded hospital's real key. This
 * process has the throwaway test KMS, so it never signs anything: it drives
 * the server over HTTP, counts rows in Postgres, and asks the server's own
 * audit/verify and chain/verify routes (as the seeded admin) for verdicts.
 * Session cookies are minted with SESSION_SECRET from .env, which the server
 * shares.
 *
 * It writes into the seeded hospital's record and audit chains, so it REFUSES
 * to start unless those tables are empty, and TRUNCATEs them at the end.
 */

const BASE = process.env.MEDREC_E2E_BASE_URL;
const HOSPITAL = "11111111-1111-4111-8111-111111111111";
const PASSWORD = "correct-horse-battery-staple";

const PHI = {
  diagnosis: "E2E-Zebra-fever-4412 with hepatic involvement",
  medication: "e2e-phi-quinolone-5531",
  notes: "E2E-PHI-NOTE patient disclosed something sensitive",
  amended: "E2E-PHI-AMENDED dose doubled",
};

type Cookie = string;
interface Users {
  doctor: { id: string; cookie: Cookie };
  labtech: { id: string; cookie: Cookie };
  admin: { id: string; cookie: Cookie };
  patient: { id: string; cookie: Cookie };
}

let users: Users;
let patientId: string;
let ownsTables = false;
let mfaUserId: string | null = null;

async function mint(email: string): Promise<{ id: string; cookie: Cookie }> {
  const user = await prisma.user.findUniqueOrThrow({
    where: { email },
    select: { id: true, role: true, organizationId: true },
  });
  const token = await issueSessionToken({
    userId: user.id,
    role: user.role,
    organizationId: user.organizationId,
    mfaSatisfied: false,
  });
  return { id: user.id, cookie: `${SESSION_COOKIE_NAME}=${token}` };
}

/** Response bodies are arbitrary JSON; tests index into them freely. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyJson = any;
type HttpResult = { status: number; text: string; json: AnyJson; setCookie: string | null };

async function call(
  method: string,
  path: string,
  opts: { cookie?: Cookie; purpose?: string; body?: unknown } = {},
): Promise<HttpResult> {
  const headers: Record<string, string> = {};
  if (opts.cookie) headers.cookie = opts.cookie;
  if (opts.purpose) headers["x-purpose-of-use"] = opts.purpose;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const response = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    redirect: "manual",
  });
  const text = await response.text();
  let json: unknown = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: response.status, text, json, setCookie: response.headers.get("set-cookie") };
}

async function counts() {
  const [chained, unattributed] = await Promise.all([
    prisma.auditEvent.count(),
    prisma.unattributedAuditEvent.count(),
  ]);
  return { chained, unattributed };
}

/**
 * Runs one request and asserts it produced EXACTLY ONE audit event across
 * both stores, matching `expected`. Returns the response.
 */
async function oneEvent(
  request: () => Promise<Awaited<ReturnType<typeof call>>>,
  expected: Record<string, unknown> & { store: "CHAINED" | "UNATTRIBUTED" },
) {
  const before = await counts();
  const response = await request();
  const after = await counts();
  const addedChained = after.chained - before.chained;
  const addedUnattributed = after.unattributed - before.unattributed;
  expect({ addedChained, addedUnattributed }).toEqual(
    expected.store === "CHAINED"
      ? { addedChained: 1, addedUnattributed: 0 }
      : { addedChained: 0, addedUnattributed: 1 },
  );
  const { store, ...fields } = expected;
  const row =
    store === "CHAINED"
      ? await prisma.auditEvent.findFirstOrThrow({ orderBy: [{ timestamp: "desc" }, { seq: "desc" }] })
      : await prisma.unattributedAuditEvent.findFirstOrThrow({ orderBy: { seq: "desc" } });
  expect(row).toMatchObject(fields);
  return response;
}

async function verifyBothChains() {
  const audit = await call("GET", `/api/organizations/${HOSPITAL}/audit/verify`, {
    cookie: users.admin.cookie,
    purpose: "OPERATIONS",
  });
  const chain = await call("GET", `/api/organizations/${HOSPITAL}/chain/verify`, {
    cookie: users.admin.cookie,
    purpose: "OPERATIONS",
  });
  expect(audit.status).toBe(200);
  expect(chain.status).toBe(200);
  return { audit: audit.json.data.report, chain: chain.json.data.report };
}

describe.skipIf(!BASE)("audit wiring over HTTP (running server)", () => {
  beforeAll(async () => {
    const [row] = await prisma.$queryRaw<{ n: number }[]>`
      SELECT ((SELECT count(*) FROM medical_records) + (SELECT count(*) FROM chain_heads)
            + (SELECT count(*) FROM signed_anchors) + (SELECT count(*) FROM audit_events)
            + (SELECT count(*) FROM audit_heads) + (SELECT count(*) FROM audit_anchors)
            + (SELECT count(*) FROM audit_unattributed_events))::int AS n
    `;
    if (row!.n > 0) {
      throw new Error("audit e2e truncates the record and audit tables at the end, and they are not empty. Refusing.");
    }
    ownsTables = true;
    users = {
      doctor: await mint("doctor@medrec.local"),
      labtech: await mint("labtech@medrec.local"),
      admin: await mint("admin@medrec.local"),
      patient: await mint("patient@medrec.local"),
    };
    patientId = (await prisma.patientProfile.findFirstOrThrow({ orderBy: { createdAt: "asc" } })).id;
  });

  afterAll(async () => {
    if (ownsTables) {
      await truncateRecordTables();
      await truncateAuditTables();
    }
    if (mfaUserId) await prisma.user.deleteMany({ where: { id: mfaUserId } });
    await prisma.$disconnect();
  });

  // -------------------------------------------------------------------------
  describe("authentication events", () => {
    it("login success / wrong password / unknown email", async () => {
      const ok = await oneEvent(
        () => call("POST", "/api/auth/login", { body: { email: "doctor@medrec.local", password: PASSWORD } }),
        { store: "CHAINED", action: "LOGIN", result: "SUCCESS", actorUserId: users.doctor.id, organizationId: HOSPITAL },
      );
      expect(ok.status).toBe(200);
      expect(ok.setCookie).toContain(SESSION_COOKIE_NAME);

      const wrong = await oneEvent(
        () => call("POST", "/api/auth/login", { body: { email: "doctor@medrec.local", password: "wrong-password-123" } }),
        { store: "CHAINED", action: "LOGIN", result: "FAILURE", actorUserId: users.doctor.id, reason: "Invalid email or password." },
      );
      const unknown = await oneEvent(
        () => call("POST", "/api/auth/login", { body: { email: "nobody-e2e@medrec.local", password: PASSWORD } }),
        { store: "UNATTRIBUTED", action: "LOGIN", result: "FAILURE", actorRole: "ANONYMOUS", actorUserId: null },
      );
      // The HTTP answers stay indistinguishable.
      expect(wrong.status).toBe(401);
      expect(unknown.status).toBe(401);
      expect(wrong.json).toEqual(unknown.json);
    });

    it("MFA: second factor missing, then wrong code (MFA failure)", async () => {
      await oneEvent(
        () => call("POST", "/api/auth/login", { body: { email: "labtech@medrec.local", password: PASSWORD } }),
        { store: "CHAINED", action: "LOGIN", result: "FAILURE", actorUserId: users.labtech.id },
      );
      const bad = await oneEvent(
        () =>
          call("POST", "/api/auth/login", {
            body: { email: "labtech@medrec.local", password: PASSWORD, totp: "000000" },
          }),
        { store: "CHAINED", action: "LOGIN_MFA", result: "FAILURE", actorUserId: users.labtech.id },
      );
      expect(bad.status).toBe(401);
    });

    it("MFA enroll, failed activation, successful activation", async () => {
      const user = await prisma.user.create({
        data: {
          email: `e2e-mfa-${crypto.randomUUID().slice(0, 8)}@medrec.test`,
          passwordHash: await hashPassword(PASSWORD),
          role: "NURSE",
          organizationId: HOSPITAL,
        },
      });
      mfaUserId = user.id;
      const session = await mint(user.email);

      const enrolled = await oneEvent(() => call("POST", "/api/auth/mfa/enroll", { cookie: session.cookie }), {
        store: "CHAINED",
        action: "MFA_ENROLL",
        result: "SUCCESS",
        actorUserId: user.id,
        targetType: "User",
        targetId: user.id,
      });
      const secret: string = enrolled.json.data.secret;

      await oneEvent(
        () => call("POST", "/api/auth/mfa/activate", { cookie: session.cookie, body: { totp: "000000" } }),
        { store: "CHAINED", action: "MFA_ACTIVATE", result: "FAILURE", actorUserId: user.id },
      );
      const totp = await generate({ strategy: "totp", secret, period: 30 });
      const activated = await oneEvent(
        () => call("POST", "/api/auth/mfa/activate", { cookie: session.cookie, body: { totp } }),
        { store: "CHAINED", action: "MFA_ACTIVATE", result: "SUCCESS", actorUserId: user.id },
      );
      expect(activated.status).toBe(200);
      // The TOTP secret appears in no audit row.
      expect((await dumpAuditTables()).includes(secret)).toBe(false);
    });

    it("logout with and without a session; /api/me", async () => {
      await oneEvent(() => call("GET", "/api/me", { cookie: users.doctor.cookie }), {
        store: "CHAINED",
        action: "SESSION_READ",
        result: "ALLOW",
        policy: "authenticated-only",
      });
      await oneEvent(() => call("POST", "/api/auth/logout", { cookie: users.doctor.cookie }), {
        store: "CHAINED",
        action: "LOGOUT",
        result: "SUCCESS",
        actorUserId: users.doctor.id,
      });
      await oneEvent(() => call("POST", "/api/auth/logout"), {
        store: "UNATTRIBUTED",
        action: "LOGOUT",
        result: "FAILURE",
      });
    });
  });

  // -------------------------------------------------------------------------
  describe("every guard() decision, allow and deny", () => {
    let recordId: string;

    it("patient profile: allow, deny, patient self (unattributed), missing purpose", async () => {
      await oneEvent(() => call("GET", `/api/patients/${patientId}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "PATIENT_PROFILE_READ", result: "ALLOW", policy: "treatment-relationship", targetId: patientId,
      });
      await oneEvent(() => call("GET", `/api/patients/${patientId}`, { cookie: users.labtech.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "PATIENT_PROFILE_READ", result: "DENY", policy: "treatment-relationship",
      });
      await oneEvent(() => call("GET", `/api/patients/${patientId}`, { cookie: users.patient.cookie, purpose: "PATIENT_ACCESS" }), {
        store: "UNATTRIBUTED", action: "PATIENT_PROFILE_READ", result: "ALLOW", actorRole: "PATIENT", policy: "patient-self-access",
      });
      await oneEvent(() => call("GET", `/api/patients/${patientId}`, { cookie: users.doctor.cookie }), {
        store: "CHAINED", action: "PATIENT_PROFILE_READ", result: "DENY", policy: "purpose-required",
      });
    });

    it("/api/demo/access-probe: the inner guarded request is logged like any other", async () => {
      const probe = await oneEvent(
        () => call("POST", "/api/demo/access-probe", { body: { persona: "labtech", purpose: "TREATMENT" } }),
        { store: "CHAINED", action: "PATIENT_PROFILE_READ", result: "DENY", actorUserId: users.labtech.id },
      );
      expect(probe.status).toBe(200);
    });

    it("record create: exactly ONE event (SUCCESS), not guard ALLOW + create", async () => {
      const created = await oneEvent(
        () =>
          call("POST", "/api/records", {
            cookie: users.doctor.cookie,
            purpose: "TREATMENT",
            body: {
              patientId,
              recordType: "DIAGNOSIS",
              payload: {
                diagnosis: PHI.diagnosis,
                prescriptions: [{ medication: PHI.medication, doseMg: 10 }],
                notes: PHI.notes,
              },
            },
          }),
        { store: "CHAINED", action: "RECORD_CREATE", result: "SUCCESS", purpose: "TREATMENT", policy: "treatment-relationship" },
      );
      expect(created.status).toBe(201);
      recordId = created.json.data.record.id;
      const last = await prisma.auditEvent.findFirstOrThrow({ orderBy: { seq: "desc" } });
      expect(last.targetId).toBe(recordId);
    });

    it("record create: denied, and admitted-but-invalid (FAILURE)", async () => {
      await oneEvent(
        () =>
          call("POST", "/api/records", {
            cookie: users.labtech.cookie,
            purpose: "TREATMENT",
            body: { patientId, recordType: "DIAGNOSIS", payload: { notes: PHI.notes } },
          }),
        { store: "CHAINED", action: "RECORD_CREATE", result: "DENY", policy: "rbac-ceiling" },
      );
      const invalid = await oneEvent(
        () =>
          call("POST", "/api/records", {
            cookie: users.doctor.cookie,
            purpose: "TREATMENT",
            body: { patientId, recordType: "NOT_A_TYPE", payload: { notes: PHI.notes } },
          }),
        { store: "CHAINED", action: "RECORD_CREATE", result: "FAILURE" },
      );
      expect(invalid.status).toBe(422);
    });

    it("record read: allow, deny, missing purpose, no session (unattributed)", async () => {
      const read = await oneEvent(
        () => call("GET", `/api/records/${recordId}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }),
        { store: "CHAINED", action: "RECORD_READ", result: "ALLOW", targetId: recordId },
      );
      expect(read.json.data.payload.diagnosis).toBe(PHI.diagnosis);
      await oneEvent(() => call("GET", `/api/records/${recordId}`, { cookie: users.doctor.cookie, purpose: "RESEARCH" }), {
        store: "CHAINED", action: "RECORD_READ", result: "DENY", purpose: "RESEARCH",
      });
      await oneEvent(() => call("GET", `/api/records/${recordId}`, { cookie: users.patient.cookie, purpose: "PATIENT_ACCESS" }), {
        store: "CHAINED", action: "RECORD_READ", result: "ALLOW", actorRole: "PATIENT", organizationId: HOSPITAL,
      });
      await oneEvent(() => call("GET", `/api/records/${recordId}`, { cookie: users.doctor.cookie }), {
        store: "CHAINED", action: "RECORD_READ", result: "DENY", policy: "purpose-required",
      });
      await oneEvent(() => call("GET", `/api/records/${recordId}`, { purpose: "TREATMENT" }), {
        store: "UNATTRIBUTED", action: "RECORD_READ", result: "DENY", policy: "authentication-required",
      });
      // A non-UUID route param: the resource resolver's lookup fails (the
      // guard's existing 500 path), logged as FAILURE - and the text itself is
      // never written into the log.
      const garbage = await oneEvent(() => call("GET", `/api/records/${encodeURIComponent(PHI.diagnosis)}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "RECORD_READ", result: "FAILURE", policy: "resource-resolution", targetId: null,
      });
      expect(garbage.status).toBe(500);
    });

    it("versions, signature, list, amend: allow and deny", async () => {
      await oneEvent(() => call("GET", `/api/records/${recordId}/versions`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "RECORD_VERSIONS_LIST", result: "ALLOW",
      });
      await oneEvent(() => call("GET", `/api/records/${recordId}/versions`, { cookie: users.labtech.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "RECORD_VERSIONS_LIST", result: "DENY",
      });
      await oneEvent(() => call("GET", `/api/records/${recordId}/signature`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "RECORD_SIGNATURE_VERIFY", result: "ALLOW",
      });
      await oneEvent(() => call("GET", `/api/records/${recordId}/signature`, { cookie: users.doctor.cookie, purpose: "RESEARCH" }), {
        store: "CHAINED", action: "RECORD_SIGNATURE_VERIFY", result: "DENY",
      });
      await oneEvent(() => call("GET", `/api/records?patientId=${patientId}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "RECORD_LIST", result: "ALLOW",
      });
      const amended = await oneEvent(
        () =>
          call("POST", `/api/records/${recordId}/amend`, {
            cookie: users.doctor.cookie,
            purpose: "TREATMENT",
            body: { payload: { notes: PHI.amended } },
          }),
        { store: "CHAINED", action: "RECORD_AMEND", result: "SUCCESS" },
      );
      expect(amended.status).toBe(201);
      await oneEvent(
        () =>
          call("POST", `/api/records/${recordId}/amend`, {
            cookie: users.labtech.cookie,
            purpose: "TREATMENT",
            body: { payload: { notes: PHI.amended } },
          }),
        { store: "CHAINED", action: "RECORD_AMEND", result: "DENY" },
      );
      // Amending the superseded v1 again: admitted, refused by the service.
      await oneEvent(
        () =>
          call("POST", `/api/records/${recordId}/amend`, {
            cookie: users.doctor.cookie,
            purpose: "TREATMENT",
            body: { payload: { notes: PHI.amended } },
          }),
        { store: "CHAINED", action: "RECORD_AMEND", result: "FAILURE" },
      );
    });

    it("chain verify and audit routes: admin allowed; others, wrong purpose, other org denied", async () => {
      await oneEvent(() => call("GET", `/api/organizations/${HOSPITAL}/chain/verify`, { cookie: users.admin.cookie, purpose: "OPERATIONS" }), {
        store: "CHAINED", action: "RECORD_CHAIN_VERIFY", result: "ALLOW",
      });
      await oneEvent(() => call("GET", `/api/organizations/${HOSPITAL}/chain/verify`, { cookie: users.doctor.cookie, purpose: "OPERATIONS" }), {
        store: "CHAINED", action: "RECORD_CHAIN_VERIFY", result: "DENY",
      });
      const verified = await oneEvent(
        () => call("GET", `/api/organizations/${HOSPITAL}/audit/verify`, { cookie: users.admin.cookie, purpose: "OPERATIONS" }),
        { store: "CHAINED", action: "AUDIT_CHAIN_VERIFY", result: "ALLOW", policy: "audit-log-review" },
      );
      expect(verified.json.data.report.valid).toBe(true);
      // Deny-overrides returns the first denial in policy order.
      for (const [cookie, purpose, store, policy] of [
        [users.doctor.cookie, "OPERATIONS", "CHAINED", "rbac-ceiling"],
        // Patients belong to no org; the target org (the hospital) owns the event.
        [users.patient.cookie, "OPERATIONS", "CHAINED", "patient-self-access"],
        [users.admin.cookie, "TREATMENT", "CHAINED", "audit-log-review"],
      ] as const) {
        await oneEvent(() => call("GET", `/api/organizations/${HOSPITAL}/audit/verify`, { cookie, purpose }), {
          store, action: "AUDIT_CHAIN_VERIFY", result: "DENY", policy, organizationId: HOSPITAL,
        });
      }
      // Another (nonexistent) org: denied, logged in the admin's own org.
      await oneEvent(
        () => call("GET", `/api/organizations/00000000-0000-4000-8000-0000000000ee/audit`, { cookie: users.admin.cookie, purpose: "OPERATIONS" }),
        { store: "CHAINED", action: "AUDIT_LOG_LIST", result: "DENY", organizationId: HOSPITAL },
      );
      const page = await oneEvent(
        () => call("GET", `/api/organizations/${HOSPITAL}/audit?limit=5`, { cookie: users.admin.cookie, purpose: "OPERATIONS" }),
        { store: "CHAINED", action: "AUDIT_LOG_LIST", result: "ALLOW" },
      );
      expect(page.json.data.events).toHaveLength(5);
      expect(page.json.data.nextCursor).toBe(page.json.data.events[4].seq);
      for (const event of page.json.data.events) {
        expect(Object.keys(event).sort()).toEqual(
          [
            "action", "actorRole", "actorUserId", "eventHash", "id", "keyVersion", "organizationId", "policy",
            "previousHash", "purpose", "reason", "result", "seq", "signature", "signingKeyRef", "targetId",
            "targetType", "timestamp",
          ].sort(),
        );
      }
      // No write route exists.
      for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
        const r = await call(method, `/api/organizations/${HOSPITAL}/audit`, { cookie: users.admin.cookie, purpose: "OPERATIONS", body: {} });
        expect(r.status).toBe(405);
      }
    });
  });

  // -------------------------------------------------------------------------
  describe("FAIL-CLOSED over HTTP (Postgres refuses audit inserts)", () => {
    it("read returns 503 with no clinical data; create rolls back; login sets no cookie", async () => {
      const record = await prisma.medicalRecord.findFirstOrThrow({ where: { version: 1 } });
      const before = {
        records: await prisma.medicalRecord.count(),
        chainHead: await prisma.chainHead.findUnique({ where: { organizationId: HOSPITAL } }),
        auditHead: await prisma.auditHead.findUnique({ where: { organizationId: HOSPITAL } }),
        ...(await counts()),
      };

      const [read, create, amend, login, profile] = await withAuditWritesFailing(async () => [
        await call("GET", `/api/records/${record.id}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }),
        await call("POST", "/api/records", {
          cookie: users.doctor.cookie,
          purpose: "TREATMENT",
          body: { patientId, recordType: "DIAGNOSIS", payload: { diagnosis: PHI.diagnosis } },
        }),
        await call("POST", `/api/records/${record.id}/amend`, {
          cookie: users.doctor.cookie,
          purpose: "TREATMENT",
          body: { payload: { notes: PHI.amended } },
        }),
        await call("POST", "/api/auth/login", { body: { email: "doctor@medrec.local", password: PASSWORD } }),
        await call("GET", `/api/patients/${patientId}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }),
      ]);

      for (const r of [read, create, login, profile]) {
        expect(r.status).toBe(503);
        expect(r.json.error.code).toBe("AUDIT_UNAVAILABLE");
      }
      // amend on superseded v1 would be 409 normally; with audit down the
      // refusal itself cannot be logged, so it fails closed too.
      expect(amend.status).toBe(503);
      expect(read.text).not.toContain(PHI.diagnosis);
      expect(read.text).not.toContain("payload");
      expect(profile.text).not.toContain("Lovelace");
      expect(login.setCookie ?? "").not.toContain(`${SESSION_COOKIE_NAME}=e`);

      const after = {
        records: await prisma.medicalRecord.count(),
        chainHead: await prisma.chainHead.findUnique({ where: { organizationId: HOSPITAL } }),
        auditHead: await prisma.auditHead.findUnique({ where: { organizationId: HOSPITAL } }),
        ...(await counts()),
      };
      expect(after).toEqual(before);

      // Recovered: the same read now succeeds, with its event.
      await oneEvent(() => call("GET", `/api/records/${record.id}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }), {
        store: "CHAINED", action: "RECORD_READ", result: "ALLOW",
      });
    });
  });

  // -------------------------------------------------------------------------
  describe("CONCURRENCY over HTTP (live server + Postgres)", () => {
    it("40 concurrent creates, reads and denials: one event per request, both chains valid", async () => {
      const record = await prisma.medicalRecord.findFirstOrThrow({ orderBy: { chainSeq: "desc" } });
      const requests: Array<() => Promise<Awaited<ReturnType<typeof call>>>> = [];
      for (let i = 0; i < 10; i++)
        requests.push(() =>
          call("POST", "/api/records", {
            cookie: users.doctor.cookie,
            purpose: "TREATMENT",
            body: { patientId, recordType: "CONSULTATION_NOTE", payload: { notes: `${PHI.notes} #${i}` } },
          }),
        );
      for (let i = 0; i < 10; i++)
        requests.push(() => call("GET", `/api/records/${record.id}`, { cookie: users.doctor.cookie, purpose: "TREATMENT" }));
      for (let i = 0; i < 10; i++)
        requests.push(() => call("GET", `/api/records/${record.id}`, { cookie: users.labtech.cookie, purpose: "TREATMENT" }));
      for (let i = 0; i < 10; i++)
        requests.push(() => call("GET", `/api/patients/${patientId}`, { cookie: users.labtech.cookie, purpose: "TREATMENT" }));

      const before = await counts();
      const recordsBefore = await prisma.medicalRecord.count();
      const started = Date.now();
      const responses = await Promise.all(requests.map((r) => r()));
      const elapsed = Date.now() - started;
      const after = await counts();

      const statuses = responses.map((r) => r.status);
      expect(statuses.filter((s) => s === 201)).toHaveLength(10);
      expect(statuses.filter((s) => s === 200)).toHaveLength(10);
      expect(statuses.filter((s) => s === 403)).toHaveLength(20);
      expect(after.chained - before.chained).toBe(40);
      expect(after.unattributed - before.unattributed).toBe(0);
      expect((await prisma.medicalRecord.count()) - recordsBefore).toBe(10);

      const rows = await prisma.auditEvent.findMany({ where: { organizationId: HOSPITAL }, orderBy: { seq: "asc" } });
      expect(rows.map((r) => r.seq)).toEqual(rows.map((_, i) => i + 1));
      expect(new Set(rows.map((r) => r.previousHash)).size).toBe(rows.length);

      const { audit, chain } = await verifyBothChains();
      expect(audit.valid).toBe(true);
      expect(chain.valid).toBe(true);
      console.info(
        `[concurrency/http] 40 concurrent requests (10 creates, 10 reads, 20 denials) via ${BASE}: ` +
          `40 audit events, audit chain ${audit.length} valid, record chain ${chain.length} valid, ${elapsed}ms`,
      );
    }, 120_000);
  });

  // -------------------------------------------------------------------------
  describe("PHI", () => {
    it("no clinical string, name, MRN, DOB or TOTP secret appears in any audit table", async () => {
      const profile = await prisma.patientProfile.findUniqueOrThrow({ where: { id: patientId } });
      const dump = (await dumpAuditTables()).toLowerCase();
      expect(dump.length).toBeGreaterThan(1000);
      const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      for (const needle of [
        ...Object.values(PHI),
        "zebra",
        "quinolone",
        "e2e-phi",
        profile.givenName,
        profile.familyName,
        profile.mrn,
        profile.dateOfBirth.toISOString().slice(0, 10),
        "doctor@medrec.local",
        "nobody-e2e@medrec.local",
        PASSWORD,
      ]) {
        const pattern = new RegExp(`(^|[^a-z0-9])${escape(needle.toLowerCase())}([^a-z0-9]|$)`);
        expect(`${needle}: ${pattern.test(dump)}`).toBe(`${needle}: false`);
      }
    });

    it("final: both hospital chains verify through the server", async () => {
      const { audit, chain } = await verifyBothChains();
      expect(audit).toMatchObject({ valid: true, firstBrokenEvent: null });
      expect(chain).toMatchObject({ valid: true, firstBrokenLink: null });
    });
  });
});
