import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { z } from "zod";

import { issueSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth";
import { evaluate, resolveRelationship, type Purpose } from "@/lib/authz";
import { prisma } from "@/lib/db";
import { env } from "@/lib/env";
import { badRequest, error, ok, validationFailed } from "@/lib/http/responses";

/**
 * THE ONE ADDED ENDPOINT — a read-only probe backing the Access Control
 * Explorer. Nothing else in this feature touches the backend.
 *
 * ── Why it exists ─────────────────────────────────────────────────────────
 * The explorer has to act as three different callers at once. Sessions are
 * httpOnly cookies, and a browser holds exactly one, so the UI cannot
 * impersonate three principals on its own.
 *
 * ── What is genuinely real here ───────────────────────────────────────────
 *   • The session token is minted by the real `issueSessionToken()` — a real
 *     signed JWT that `guard()` verifies normally.
 *   • The verdict comes from a real HTTP request to the real
 *     `/api/patients/:id` route. `guard()` runs in full: it verifies the
 *     cookie, reloads the principal from Postgres, resolves the care
 *     relationship from Postgres, and calls the ABAC evaluator. No policy
 *     logic is reimplemented anywhere.
 *   • The {policy, reason} pair comes from the real `evaluate()` with a real
 *     `resolveRelationship()` — the same functions `guard()` itself calls.
 *
 * ── What is deliberately bypassed, and why ────────────────────────────────
 * This endpoint does NOT check a password or a TOTP code before minting the
 * session. Authentication is a separate concern, demonstrated for real on
 * /login. (It is also unavoidable here: the seeded lab tech has MFA enabled,
 * so no server-side password login is possible for that persona.) The UI
 * states this plainly rather than implying the personas logged in.
 *
 * ── Why `guard()` cannot simply return the reason ─────────────────────────
 * On a denial the patient route returns a flat 403 with no policy detail, by
 * design — a specific reason would confirm whether a record exists. That is
 * why the reason is surfaced here, server-side, instead of being read out of
 * the 403 body.
 *
 * ── Containment ───────────────────────────────────────────────────────────
 * Minting a session without credentials is a backdoor if it ever ships, so:
 *   • it is hard-disabled unless NODE_ENV is development or test, and
 *   • it will only mint for the three seeded demo accounts, by exact email.
 * It performs no database writes.
 */

const DEMO_EMAILS = {
  doctor: "doctor@medrec.local",
  labtech: "labtech@medrec.local",
  patient: "patient@medrec.local",
} as const;

type PersonaId = keyof typeof DEMO_EMAILS;

const PERSONA_COPY: Record<
  PersonaId,
  { label: string; caption: string; expectation: string }
> = {
  doctor: {
    label: "Dr. Reyes",
    caption: "Doctor · active care relationship with this patient",
    expectation: "Reaches the chart only for TREATMENT.",
  },
  labtech: {
    label: "J. Okafor",
    caption: "Lab tech · no care relationship with this patient",
    expectation: "Role permits reading a profile; the relationship does not.",
  },
  patient: {
    label: "Ada Lovelace",
    caption: "The patient · this is her own record",
    expectation: "Reaches her own record only under PATIENT_ACCESS.",
  },
};

const PURPOSES: ReadonlyArray<Purpose> = [
  "TREATMENT",
  "RESEARCH",
  "PATIENT_ACCESS",
];

const probeSchema = z.object({
  persona: z.enum(["doctor", "labtech", "patient"]),
  /** null models omitting the X-Purpose-Of-Use header entirely. */
  purpose: z.enum(["TREATMENT", "RESEARCH", "PATIENT_ACCESS"]).nullable(),
});

function demoDisabled(): NextResponse | null {
  if (env.NODE_ENV === "production") {
    return error(
      404,
      "NOT_FOUND",
      "The demo probe is not available in production",
    );
  }
  return null;
}

/** Describes the available inputs, so the client hardcodes no ids. */
export async function GET() {
  const disabled = demoDisabled();
  if (disabled) return disabled;

  const patient = await prisma.patientProfile.findFirst({
    select: { id: true, mrn: true, givenName: true, familyName: true },
    orderBy: { createdAt: "asc" },
  });

  if (!patient) {
    return error(
      503,
      "NOT_SEEDED",
      "No patient profile found. Run: npm run db:seed",
    );
  }

  const personas = await Promise.all(
    (Object.keys(DEMO_EMAILS) as PersonaId[]).map(async (id) => {
      const user = await prisma.user.findUnique({
        where: { email: DEMO_EMAILS[id] },
        select: { id: true, email: true, role: true, mfaEnabledAt: true },
      });

      if (!user) return null;

      // Read the real relationship so the UI can show the input vector
      // truthfully rather than asserting it.
      const relationship = await resolveRelationship(
        { id: user.id, role: user.role, organizationId: null },
        patient.id,
      );

      return {
        id,
        email: user.email,
        role: user.role,
        mfaEnabled: user.mfaEnabledAt !== null,
        relationship,
        ...PERSONA_COPY[id],
      };
    }),
  );

  return ok({
    patient,
    personas: personas.filter((persona) => persona !== null),
    purposes: PURPOSES,
  });
}

export async function POST(request: NextRequest) {
  const disabled = demoDisabled();
  if (disabled) return disabled;

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return badRequest("Request body must be valid JSON");
  }

  const parsed = probeSchema.safeParse(body);
  if (!parsed.success) {
    return validationFailed(parsed.error.issues);
  }

  const { persona, purpose } = parsed.data;

  const patient = await prisma.patientProfile.findFirst({
    select: { id: true },
    orderBy: { createdAt: "asc" },
  });
  if (!patient) {
    return error(503, "NOT_SEEDED", "No patient profile found. Run: npm run db:seed");
  }

  const user = await prisma.user.findUnique({
    where: { email: DEMO_EMAILS[persona] },
    select: { id: true, email: true, role: true, organizationId: true },
  });
  if (!user) {
    return error(503, "NOT_SEEDED", "Seeded demo user missing. Run: npm run db:seed");
  }

  // A real, signed session token for this principal.
  const token = await issueSessionToken({
    userId: user.id,
    role: user.role,
    organizationId: user.organizationId,
    mfaSatisfied: false,
  });

  // A real HTTP request to the real guarded route. guard() runs in full.
  const target = new URL(`/api/patients/${patient.id}`, request.nextUrl.origin);
  const headers = new Headers({ cookie: `${SESSION_COOKIE_NAME}=${token}` });
  if (purpose) {
    headers.set("x-purpose-of-use", purpose);
  }

  const startedAt = Date.now();
  const response = await fetch(target, { headers, cache: "no-store" });
  const durationMs = Date.now() - startedAt;

  const responseBody: unknown = await response.json().catch(() => null);

  // The same policy engine guard() uses, invoked directly so the UI can show
  // the reason the 403 body withholds. Not a reimplementation — these are the
  // real `resolveRelationship` and `evaluate`.
  const authzUser = {
    id: user.id,
    role: user.role,
    organizationId: user.organizationId,
  };
  const relationship = await resolveRelationship(authzUser, patient.id);

  const decision = purpose
    ? evaluate({
        user: authzUser,
        action: "read",
        resource: {
          type: "PatientProfile",
          id: patient.id,
          patientId: patient.id,
        },
        purpose,
        relationship,
      })
    : {
        decision: "DENY" as const,
        policy: "purpose-required",
        reason:
          "No X-Purpose-Of-Use header was sent, so the guard refused before any policy ran.",
      };

  const allowed = response.status === 200;

  return ok({
    input: {
      persona,
      email: user.email,
      role: user.role,
      purpose,
      patientId: patient.id,
      relationship,
    },
    http: {
      status: response.status,
      allowed,
      durationMs,
      body: responseBody,
    },
    decision,
    /**
     * Whether the live HTTP verdict and the policy engine agree. They always
     * should; showing it makes a divergence impossible to miss.
     */
    corroborated: allowed === (decision.decision === "ALLOW"),
  });
}
