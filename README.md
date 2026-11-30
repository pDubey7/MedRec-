# MedRec

A privacy-preserving, tamper-evident medical record platform. This is the
foundation: data model, authentication, and the access-control skeleton.

**Stack** — Next.js 16 (App Router), TypeScript (strict), Prisma 7 + PostgreSQL,
Tailwind CSS v4, Zod v4. Package manager: npm.

---

## The one idea worth reading first

**A role is a ceiling, not a decision.**

Authorisation runs in two stages that are deliberately kept apart:

| Stage | Question it answers | Lives in |
| --- | --- | --- |
| RBAC | *Could someone in this role ever do this?* | `src/lib/authz/rbac.ts` |
| ABAC | *May **this** person touch **this** record, **right now**, for **this** reason?* | `src/lib/authz/abac.ts` |

Passing RBAC is necessary but never sufficient. A doctor holds `read` on
`PatientProfile` for every patient in the system — and is still refused any
chart they have no active care relationship with. That is the whole point: it
closes the insider-browsing hole that role-only systems leave open.

Authentication (*who are you*) is a separate concern again, in `src/lib/auth`.
It has no opinion about permissions, and `lib/authz` never touches passwords or
sessions.

---

## Setup

Requires Node 20+, npm, and Docker.

```bash
npm install --legacy-peer-deps   # see "Notes on versions" for why the flag
cp .env.example .env             # then fill in the two secrets (see below)
npm run db:up                    # start PostgreSQL in Docker
npx prisma migrate deploy --config prisma7.config.ts   # apply migrations (NOT db:migrate, see below)
npm run db:generate              # generate the Prisma client (gitignored)
npm run db:seed                  # load the demo org, doctor, patient, lab tech
npm run dev                      # http://localhost:3000
```

> **Do not use `prisma migrate dev` (`npm run db:migrate`) on this repo.** The
> prompt-3 migration `20260908212034_add_medical_record` has a checksum drift
> (trigger SQL was appended after it was applied), so `migrate dev` detects the
> drift and demands a database reset. Apply migrations with `migrate deploy`
> instead; see [Migrations](#migrations).

> `db:generate` is not optional on a fresh clone. `src/generated/prisma` is
> generated code and therefore gitignored, and `prisma migrate dev` skips
> generation when the schema is already in sync — so without this step
> `db:seed` fails with `Cannot find module '../src/generated/prisma/enums'`.

Generate the two required secrets and paste them into `.env`:

```bash
openssl rand -base64 48      # -> SESSION_SECRET
openssl rand -base64 32      # -> KMS_MASTER_KEY (must decode to exactly 32 bytes)
```

`src/lib/env.ts` validates the environment at boot, so a missing or malformed
secret fails immediately and loudly rather than degrading to a weak default.

> If port 5432 is already in use, set `POSTGRES_PORT` in `.env` to something
> free and update the port in `DATABASE_URL` to match.

### Commands

| Command | Purpose |
| --- | --- |
| `npm run dev` | Development server |
| `npm run build` / `npm start` | Production build and serve |
| `npm run typecheck` | `tsc --noEmit` |
| `npm test` / `npm run test:watch` | Vitest |
| `npm run lint` | ESLint |
| `npm run db:up` / `db:down` | Start / stop the Postgres container |
| `npm run db:migrate` | `prisma migrate dev`. **Do not use** on this repo: checksum drift makes it demand a reset. See [Migrations](#migrations) |
| `npm run db:deploy` | Apply migrations without generating (for CI/prod) |
| `npm run db:generate` | Regenerate the Prisma client |
| `npm run db:seed` | Seed demo data |
| `npm run db:reset` | Drop, re-migrate, re-seed |
| `npm run db:studio` | Prisma Studio |
| `npm run demo:tamper` | Tamper-evidence demo against the dev DB; see [Tamper-evidence](#tamper-evidence) |
| `npm run demo:audit-tamper` | Audit-log tamper demo against the dev DB; see [Audit log](#audit-log-srclibaudit) |
| `npm run job:integrity` | Scheduled integrity job: for every org with a key, sign a chain anchor, seal a Merkle batch, sign an audit anchor (idempotent; run from cron). See [Merkle batching](#merkle-batching-and-unified-verification-srclibmerkle-srclibintegrity) |
| `npm run demo:consent` | Consent grant → read → revoke → denied, then a break-glass read with its audit trail; see [Consent and break-glass](#consent-and-break-glass-srclibconsent-srclibbreak-glass) |

Seeded accounts all share the password `correct-horse-battery-staple`:
`doctor@medrec.local`, `patient@medrec.local`, `labtech@medrec.local`,
`admin@medrec.local` (verifies the record and audit chains).
The doctor and patient are linked by a `CareRelationship`, because without that
row the doctor is correctly denied the chart.

### Migrations

`prisma migrate dev` is not usable here: migration
`20260908212034_add_medical_record` was edited (trigger SQL appended) after it
was applied, so its stored checksum no longer matches and `migrate dev` insists
on resetting the database. Never reset a dev database you care about to work
around it. Instead:

```bash
# Apply all pending migrations (fresh clone or existing DB):
npx prisma migrate deploy --config prisma7.config.ts

# Authoring a NEW migration: diff the live DB against the schema, save the SQL
# into a new migrations/<timestamp>_<name>/migration.sql, review it, then deploy.
mkdir -p prisma/migrations/<timestamp>_<name>
npx prisma migrate diff --config prisma7.config.ts \
  --from-config-datasource --to-schema prisma/schema.prisma \
  --script -o prisma/migrations/<timestamp>_<name>/migration.sql
npx prisma migrate deploy --config prisma7.config.ts
```

**The tamper-evidence migration (`20261104120000_tamper_evidence`) must run on
an empty `medical_records` table.** It makes `previousHash`, `signature` and
`signingKeyRef` `NOT NULL`, and it refuses (raises an exception) if any rows
exist: pre-chain rows were never signed at write time, and signing them now
would vouch for data the system never attested. In development, `TRUNCATE
medical_records` before deploying it. A real deployment would need a planned
re-attestation instead.

---

## Data model

```
Organization ──< User ──1:1── PatientProfile
                  │                  │
                  └──< CareRelationship >──┘
```

`CareRelationship` is not in the original model list, but the treatment policy
is only meaningful with real relationship data behind it — a rule that reads its
input from the request body would be decorative.

### No column holds a private key or a raw secret

- `Organization.publicKeyRef` is an *identifier* (`kms://...`) that resolves to a
  **public** key in the key service. Never key material. The seed mints a real
  Ed25519 key via `kms.generateSigningKey()`; the private half stays wrapped
  inside the KMS.
- `User.passwordHash` is an Argon2id PHC string — salted, parameterised, one-way.
- `User.mfaSecret` holds the TOTP seed **wrapped by the KMS** (AES-256-GCM),
  not the seed. The master key lives outside the database, so a dump of the
  `users` table yields nothing usable on its own. See
  [Cryptography design](#cryptography-design); in production the master key
  belongs in a KMS/HSM and never enters the process.

You can see this for yourself after enrolling MFA:

```
$ psql -c 'select "mfaSecret" from users where email = ...'
v1.Myunr7iKeYwoS4gY.3DSiIfdA7eDW2N...     <- versioned ciphertext, not a seed
```

---

## Authentication (`src/lib/auth`)

| Module | Responsibility |
| --- | --- |
| `password.ts` | Argon2id hashing (19 MiB / t=2 / p=1, per OWASP), rehash-on-login, timing equalisation |
| `mfa.ts` | TOTP enrol / verify, QR generation, replay protection |
| `session.ts` | Signed JWT (HS256, `jose`) in an httpOnly cookie |
| `service.ts` | The use-cases: register, login, enrol, activate |
| `schemas.ts` | Zod schemas for every request body |

Notable decisions:

- **Login is one endpoint, two legs.** POST email + password; an MFA-enabled
  account gets `401 MFA_REQUIRED`, and the client re-posts with a `totp` code.
  No cookie is issued until every required factor is satisfied.
- **Enrolment is two-phase.** `mfaSecret` is written on enrol, but `mfaEnabledAt`
  stays null until the user proves possession via `/activate` — so an abandoned
  enrolment cannot lock anyone out.
- **TOTP codes cannot be replayed.** The accepted RFC 6238 time step is stored in
  `mfaLastTimeStep` and passed back as otplib's `afterTimeStep`, so a code
  captured in flight is useless even inside its own 30-second window.
- **Sessions are short-lived (15 min) and carry no authority.** Role and
  organisation are re-read from the database on every request, so a revoked or
  re-roled user loses access on the next call rather than at token expiry. The
  cookie only carries `sub`, `jti`, and `amr` (which factors were used).
- **Unknown email and wrong password are indistinguishable**, in both response
  body and rough response time.

---

## Authorization (`src/lib/authz`)

### RBAC — `can(user, action, resource)`

A typed matrix of `Role → ResourceType → Action[]`. Deny-by-default: a pair
absent from the table grants nothing. `Action` and `ResourceType` are closed
unions, so a typo is a compile error rather than a silent allow.

Worth noting in the matrix: `HOSPITAL_ADMIN` administers users and reads the
audit log but has **no standing route to clinical content**, and `RESEARCHER`
can only reach `ResearchDataset`.

### ABAC — `evaluate(context)`

Takes `{ user, action, resource, purpose, relationship }` and returns
`{ decision: "ALLOW" | "DENY", policy, reason }`.

Combination is **deny-overrides, closed by default**:

1. Any applicable policy returning DENY decides the request.
2. Otherwise at least one applicable policy must ALLOW.
3. A context no policy speaks to is denied.

Rule 3 matters: a new resource type is unreachable until someone writes a policy
for it, instead of being accidentally exposed.

Policies are pure functions of the context and never touch the database, which
keeps them reproducible and trivial to unit-test. Relationship facts are
resolved separately by `resolveRelationship()` — **from the database, never from
the request**, so a caller cannot assert its own relationship.

| Policy | Effect |
| --- | --- |
| `rbac-ceiling` | Denies anything the role cannot do. Can only ever deny. |
| `clinical-access` | Treatment relationship **OR** active consent **OR** active break-glass. Returns `treatment-relationship`'s own result unchanged whenever the subject holds no grant. See [Consent and break-glass](#consent-and-break-glass-srclibconsent-srclibbreak-glass) |
|   ↳ `treatment-relationship` | **The first real policy**. See below. |
|   ↳ `consent` | An active patient consent covering this grantee, purpose and record type |
|   ↳ `break-glass` | An active break-glass grant, `EMERGENCY` only, `DOCTOR` only |
| `patient-self-access` | A patient may read their own record under `PATIENT_ACCESS`. |
| `consent-management` | Only the patient, on their own record, under `PATIENT_ACCESS`, manages consents |
| `break-glass` / `break-glass-review` | A doctor opens/ends their own grant (`EMERGENCY`); an org's admin reviews its grants (`OPERATIONS`) |
| `research-deidentification` | Researchers get de-identified data only, under `RESEARCH`. |

### The treatment-relationship policy

A clinician may reach a patient's clinical data only when **both** hold:

1. purpose-of-use is `TREATMENT`, **and**
2. an active `CareRelationship` links that clinician to that patient.

Purpose-of-use is a first-class input, not metadata: the same doctor reading the
same chart is permitted under `TREATMENT` and refused under `RESEARCH`.

### Enforcement

Two layers, and only the second is load-bearing:

- **`src/middleware.ts`** — Edge runtime, so Prisma is unavailable. It only
  checks that a session cookie is validly signed and unexpired, then 401s API
  calls or redirects browser traffic to `/login`. It makes **no** resource-level
  judgement. Defence in depth: deleting it must never grant access.
- **`guard()` in `src/lib/http/guard.ts`** — the real gate. Runs authentication
  (verify cookie → reload principal from the database), then authorisation
  (resolve relationship → `evaluate`), and only then the handler. Authorisation
  runs *before* the record is fetched, so a denial cannot be used to probe
  whether a patient exists. Every decision, allow or deny, is written to the
  [audit log](#audit-log-srclibaudit) (deny with its deciding policy and
  reason), while the caller gets a flat 403.

```ts
export const GET = guard<{ patientId: string }>(
  {
    audit: { action: "PATIENT_PROFILE_READ" },  // required on every route
    authorize: {
      action: "read",
      purpose: purposeFromHeader,          // X-Purpose-Of-Use
      resource: ({ params }) => ({
        type: "PatientProfile",
        id: params.patientId,
        patientId: params.patientId,
      }),
    },
  },
  async ({ params, principal, authz }) => { /* fully vetted here */ },
);
```

---

## API

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | — | `{ email, password, role, organizationId? }` |
| POST | `/api/auth/login` | — | `{ email, password, totp? }` |
| POST | `/api/auth/logout` | — | Clears the cookie |
| POST | `/api/auth/mfa/enroll` | session | Returns `secret`, `otpauthUrl`, `qrCodeDataUrl` |
| POST | `/api/auth/mfa/activate` | session | `{ totp }` — completes enrolment |
| GET | `/api/me` | session | Principal + role permission ceiling |
| GET | `/api/patients/:patientId` | session | **RBAC + ABAC**; needs `X-Purpose-Of-Use` |
| GET | `/api/organizations/:id/audit` | session | `audit-log-review`: HOSPITAL_ADMIN of that org, `OPERATIONS`. Paginated (`?limit=&before=<seq>`), PHI-free |
| GET | `/api/organizations/:id/audit/verify` | session | Same policy. Full audit-chain report, first broken event |
| POST | `/api/auth/reauthenticate` | MFA session | `{ password, totp }`. Re-issues the cookie with a `reauthAt` claim (step-up for break-glass) |
| GET / POST | `/api/patients/:patientId/consents` | MFA session | `consent-management`. POST `{ grantee: {userId}\|{organizationId}, purposes[], recordTypes[], validFrom?, validUntil }` |
| POST | `/api/patients/:patientId/consents/:consentId/revoke` | MFA session | Inserts a revocation; effective for the next request |
| POST | `/api/break-glass` | MFA session + re-auth ≤ 5 min | `{ patientId, reasonCategory, justification }`. `DOCTOR` only; 30-minute grant |
| POST | `/api/break-glass/:grantId/revoke` | MFA session | The owning doctor ends their grant early |
| GET | `/api/organizations/:id/break-glass` | session | `break-glass-review`: the org's HOSPITAL_ADMIN, `OPERATIONS`. PHI-free (no justification) |
| GET | `/api/organizations/:id/integrity` | session | `integrity-report-review`: HOSPITAL_ADMIN of that org, `OPERATIONS`. Unified verdict over records, audit and Merkle batches; PHI-free |
| POST | `/api/organizations/:id/integrity/seal` | session | Same policy (`create`). Seals every unbatched record into one signed Merkle batch; `sealed: false` when there is nothing to seal |
| GET | `/api/records/:id/proof` | session | Authorised exactly like `/signature`. Merkle inclusion proof: hashes and positions only, or `PENDING_BATCH` |

### Seeing the policy work

With the seeded data, `/api/patients/:id` behaves like this — note that cases 1
and 2 differ *only* in the relationship, and 1 and 3 *only* in the purpose:

| # | Caller | Purpose | Result |
| --- | --- | --- | --- |
| 1 | doctor, patient is theirs | `TREATMENT` | **200** — `treatment-relationship` |
| 2 | lab tech, no relationship | `TREATMENT` | **403** |
| 3 | doctor, patient is theirs | `RESEARCH` | **403** |
| 4 | doctor, patient is theirs | *(header omitted)* | **403** |
| 5 | the patient themselves | `PATIENT_ACCESS` | **200** — `patient-self-access` |
| 6 | the patient themselves | `TREATMENT` | **403** |

```bash
# 1 — allowed
curl -b jar -H 'X-Purpose-Of-Use: TREATMENT' localhost:3000/api/patients/<id>
# 3 — same person, same record, different reason: denied
curl -b jar -H 'X-Purpose-Of-Use: RESEARCH'  localhost:3000/api/patients/<id>
```

---

## File tree

```
.
├── docker-compose.yml            # local PostgreSQL 16
├── prisma7.config.ts             # Prisma 7 config (datasource url, seed command)
├── prisma/
│   ├── schema.prisma
│   ├── migrations/
│   └── seed.ts                   # hospital + doctor + patient + lab tech
├── .env.example
└── src/
    ├── middleware.ts             # edge: session presence only
    ├── generated/prisma/         # generated client (gitignored)
    ├── app/
    │   ├── page.tsx
    │   ├── login/page.tsx
    │   └── api/
    │       ├── auth/
    │       │   ├── register/route.ts
    │       │   ├── login/route.ts
    │       │   ├── logout/route.ts
    │       │   └── mfa/{enroll,activate}/route.ts
    │       ├── me/route.ts
    │       └── patients/[patientId]/route.ts
    └── lib/
        ├── env.ts                # fail-fast env validation
        ├── db.ts                 # PrismaClient singleton (pg driver adapter)
        ├── crypto/               # THE cryptography library (Node-only)
        │   ├── kms.ts            # KmsProvider + LocalKmsProvider (owns the master key)
        │   ├── symmetric.ts      # AES-256-GCM + v1.<iv>.<tag>.<ct> wire format
        │   ├── envelope.ts       # per-record DEK, wrapped by the KMS
        │   ├── hash.ts           # sha256 + canonical JSON
        │   ├── signing.ts        # Ed25519 sign / verify
        │   ├── index.ts
        │   └── *.test.ts
        ├── auth/                 # AUTHENTICATION — who you are
        │   ├── password.ts
        │   ├── mfa.ts
        │   ├── session.ts
        │   ├── service.ts
        │   ├── schemas.ts
        │   └── index.ts
        ├── authz/                # AUTHORIZATION — what you may do
        │   ├── types.ts
        │   ├── rbac.ts
        │   ├── abac.ts
        │   ├── relationship.ts
        │   ├── policies/
        │   │   ├── rbac-ceiling.ts
        │   │   ├── treatment-relationship.ts
        │   │   ├── patient-self-access.ts
        │   │   ├── research-deidentification.ts
        │   │   ├── types.ts
        │   │   └── index.ts
        │   └── index.ts
        ├── http/
        │   ├── account-audit.ts  # in-transaction audit for MFA enrol/activate
        │   ├── guard.ts          # authn -> authz -> handler
        │   └── responses.ts
        └── records/              # append-only medical records
            ├── service.ts        # create / amend / get -- NO update path
            ├── content-hash.ts   # sha256 over canonical header
            ├── schemas.ts        # Zod: clinical payload + inputs
            ├── types.ts          # metadata + audit-ready decision event
            ├── index.ts
            └── *.test.ts
```

---

## Cryptography design

`src/lib/crypto` is the **only** place in this codebase that performs
cryptography or holds key material. Nothing outside it imports `node:crypto`
for application crypto, and exactly one line in the whole repository reads the
master key. Everything is `node:crypto` — AES-256-GCM, SHA-256 and Ed25519 are
all native, so no third-party primitive is pulled in.

### Three properties that are easy to conflate

| Property | Question it answers | Mechanism here | Module |
| --- | --- | --- | --- |
| **Confidentiality** | Can an attacker *read* it? | AES-256-GCM | `symmetric.ts`, `envelope.ts` |
| **Integrity** | Has it been *changed*? | GCM auth tag; SHA-256 over canonical JSON | `symmetric.ts`, `hash.ts` |
| **Authenticity** | Who *vouches* for it? | Ed25519 signature | `signing.ts` |

They are genuinely different, and a system needs all three:

- Encryption alone is not integrity. Without an authentication tag, an attacker
  who cannot read a ciphertext can still *modify* it — in a stream cipher or CTR
  mode, flipping a bit in the ciphertext flips exactly that bit in the
  plaintext. GCM is used everywhere precisely because it refuses to decrypt
  modified data at all.
- Integrity alone is not authenticity. A hash proves a record has not changed
  *only if* you already hold a trustworthy copy of the hash. An attacker who
  rewrites a record can simply recompute its hash. That is why tamper-evidence
  needs a signature: an attacker without the private key cannot produce one that
  verifies.
- Authenticity alone is not confidentiality. A signature says who wrote a record
  and that it has not changed; it does nothing to hide the contents.

For medical records all three matter, for different reasons: confidentiality is
the patient's privacy, integrity is clinical safety (a silently altered dosage
is a patient-harm event), and authenticity is accountability — knowing *which
organisation* attested to a result.

### Why envelope encryption beats a single master key

A per-record data key (DEK), itself encrypted by the master key:

```
                                   ┌──────────────────────────────┐
  master key (KMS / HSM) ─wraps──▶ │ wrappedDek │ payload         │
        never leaves the KMS       └──────────────────────────────┘
                                          │           ▲
                                    unwrap│           │encrypted under
                                          ▼           │the DEK
                                    DEK (in memory, zeroed after use)
```

Four concrete wins over encrypting everything directly under one key:

1. **Blast radius.** A DEK recovered from a heap dump or a logging mistake
   exposes exactly one record. Leaking the master key in a single-key design
   exposes the entire database. The test suite asserts this: a DEK from one
   record fails to decrypt another.
2. **Rotation is cheap.** Rotating the master key means unwrapping and
   re-wrapping DEKs — a few dozen bytes per record — instead of decrypting and
   re-encrypting every megabyte of every chart. `rewrapRecord()` does exactly
   this and provably leaves the payload byte-identical.
3. **The master key can stay in hardware.** Only small wrap/unwrap calls cross
   the KMS boundary, so an HSM or AWS KMS that never exports key material still
   works. Streaming a 50 MB scan through a KMS is not an option; a 32-byte DEK
   is.
4. **GCM nonce hygiene.** With a 96-bit random IV, collision risk becomes real
   after roughly 2^32 messages under one key. Per-record keys mean each key
   encrypts essentially one message, putting the birthday bound out of reach.

**Envelope encryption is for large payloads only.** A 32-byte TOTP seed goes
through `kms.wrap`/`unwrap` directly — a second layer of indirection buys no
security for a secret smaller than the DEK protecting it. `wrap()` enforces a
4 KB ceiling so that a caller who *should* be using envelope encryption finds
out immediately, matching the request limits a real KMS imposes.

### Key hierarchy

```
KMS_MASTER_KEY  (env in dev; AWS KMS / HSM in production — never in the DB)
      │
      ├── wraps per-record DEKs ........... EncryptedRecord.wrappedDek
      ├── wraps TOTP seeds ................ User.mfaSecret
      └── wraps Ed25519 private keys ...... keystore, referenced by
                                            Organization.publicKeyRef
```

There is exactly **one** wrapping key. `LocalKmsProvider` owns it; no other
module may read it.

### The KMS abstraction

`KmsProvider` deliberately exposes only the operations a real KMS offers —
`generateDataKey`, `wrap`/`unwrap`, `sign`, `getPublicKey`,
`generateSigningKey` — so production swaps `LocalKmsProvider` for an AWS KMS or
PKCS#11 provider in `getKms()` with **zero changes at any call site**.

Note what is *absent*: there is no `getPrivateKey`. A caller cannot extract
signing key material even in development, so no call site can grow a dependency
that an HSM would later break. A test asserts the method does not exist.

`LocalKmsProvider` stores signing keys in a gitignored JSON keystore, mode
`0600`, holding **only wrapped** private keys — the file is useless without the
master key. Writes go through write-then-rename so a crash cannot truncate the
keystore and strand every key in it.

### Canonicalisation, and why hashing needs it

A hash only proves integrity if the same logical record always produces the same
bytes. `JSON.stringify` does not guarantee that — key order follows insertion
order, so `{a:1,b:2}` and `{b:2,a:1}` serialise differently and hash
differently. A record round-tripped through Postgres, a cache, or a JSON parser
could then fail its own integrity check.

`canonicalize()` sorts object keys, preserves array order (order is meaningful
in an array), and **throws** on anything ambiguous rather than guessing:
`NaN`/`Infinity` (which `JSON.stringify` silently turns into `null`, letting two
different records hash identically), circular structures, functions and symbols.

### Choosing a module

| You have | Use | Not |
| --- | --- | --- |
| A TOTP seed, an API token (< 4 KB) | `kms.wrap` / `kms.unwrap` | envelope — pointless overhead |
| A chart, a scan, an attachment | `encryptRecord` / `decryptRecord` | direct `symmetric` — no per-record key |
| Structured data to fingerprint | `hashObject` | `JSON.stringify` + `sha256` — not canonical |
| A record to attest to | `signObject` / `verifyObject` | a hash alone — no authenticity |
| Raw AES with a key you already hold | `symmetric` | anything hand-rolled |

### Deliberate limits

- **Verification needs no secrets.** `verify()` takes a PEM public key and no
  KMS handle, so an auditor, a downstream service, or a patient's own client can
  check a record independently.
- **Failures are indistinguishable.** A wrong key, a flipped ciphertext bit, a
  forged tag and a mismatched AAD all raise the same `DecryptionError` with the
  same message — a test asserts the messages are byte-identical. Distinguishing
  them would hand an attacker an oracle.
- **DEKs are zeroed after use** (`buffer.fill(0)`). Best-effort only: V8 may
  have copied the buffer already. It costs nothing and shortens the window in
  which a key sits in a page that could reach swap or a core dump.
- **AAD binds ciphertext to context.** Passing a record id as `aad` means a
  valid payload cannot be transplanted onto a different record.
- **IVs are never caller-supplied.** A repeated GCM nonce under one key leaks
  the XOR of two plaintexts and enables forgery, so `encrypt()` always generates
  its own.

### The MFA refactor

The pre-existing ad-hoc `lib/crypto/secret-box.ts` has been **deleted**; the
TOTP path now goes through `kms.wrap`/`unwrap`. There is no second scheme left.

**No data migration was needed, by design.** `LocalKmsProvider.wrap` uses the
same AES-256-GCM construction, the same master key, and the same
`v1.<iv>.<tag>.<ct>` serialisation the old module wrote, so existing
`User.mfaSecret` rows keep decrypting untouched. This was verified two ways: a
unit test that decrypts a row built in the legacy format, and an end-to-end
login using a secret that was genuinely enrolled before the refactor.

The one breaking change is a **rename**: `MFA_ENCRYPTION_KEY` is now
`KMS_MASTER_KEY`, because the key no longer belongs to the MFA feature — it
wraps DEKs and signing keys too. *Keep the same value* and nothing needs
re-encrypting. The alternative, leaving it named after one of its consumers,
would have been actively misleading.

### Tests

`npm test` runs 261 tests across 12 files (plus 15 opt-in HTTP e2e tests,
skipped by default). The cryptography and MFA suites below account for 146 of
them, across six files, weighted towards the negative cases that actually
matter:

| Suite | Covers |
| --- | --- |
| `symmetric.test.ts` | Round trips; tampered ciphertext / tag / IV / truncation; wrong key; AAD mismatch; malformed wire formats; identical failure messages |
| `hash.test.ts` | Known SHA-256 vectors; key-order independence; array order *preserved*; rejection of `NaN`, cycles, functions, bigints |
| `kms.test.ts` | Wrap/unwrap; cross-key rejection; oversize refusal; keystore holds no plaintext key; `0600` permissions; no `getPrivateKey` |
| `envelope.test.ts` | Per-record DEK isolation; tampered DEK and payload; AAD transplant refusal; master-key rotation |
| `signing.test.ts` | Signature over a *modified* hash fails; field added/removed/changed detected; key-order change still verifies; wrong key; malformed input returns false rather than throwing |
| `mfa.test.ts` | Enrolment round trip; replay rejection; **legacy-format secrets still decrypt** |

Tests run with a random master key and a throwaway keystore per run
(`vitest.setup.ts`), which also proves no module smuggles in a key of its own.

---

## Running the demo UI

A presentation layer over what already exists. **No mocked data anywhere** — every
result on every page is a live API call against the running backend.

### Steps

```bash
npm install --legacy-peer-deps   # arborist bug in npm 11.4.2 needs the flag
cp .env.example .env             # then fill in SESSION_SECRET and KMS_MASTER_KEY
npm run db:up                    # Postgres in Docker
npx prisma migrate deploy --config prisma7.config.ts   # schema (not db:migrate)
npm run db:generate              # Prisma client (gitignored -- required)
npm run db:seed                  # hospital, doctor, patient, lab tech
npm run dev                      # http://localhost:3000
```

If port 5432 is taken, set `POSTGRES_PORT` in `.env` and match it in
`DATABASE_URL` (this machine uses **5435**).

### Sign in with

All seeded accounts share the password `correct-horse-battery-staple`.

| Account | Role | MFA |
| --- | --- | --- |
| `doctor@medrec.local` | Doctor, treating this patient | none — signs straight in |
| `patient@medrec.local` | The patient | none |
| `labtech@medrec.local` | Lab tech, no relationship | **enrolled** — needs a TOTP code |

On `/login`, clicking a row in "Seeded demo accounts" fills the form.

> The lab tech has MFA enabled, so signing in as them needs a real authenticator
> code. Add the seed to an authenticator app first — sign in as the doctor,
> choose **Enrol an authenticator**, and scan the QR. To see the MFA *challenge*
> without an authenticator, sign in as the lab tech and watch the real
> `401 MFA_REQUIRED` transition and the `INVALID_MFA_TOKEN` error state.

### The three pages

| Page | What it shows |
| --- | --- |
| `/` | Landing, with the verified decision matrix |
| `/access-explorer` | **The centerpiece.** Change one input, watch the live verdict flip |
| `/status` | Honest project state: what is live vs. what is not built |

### Demo path (about two minutes)

1. **`/status`** — the green dot is a real reachability probe. Six capabilities
   are live; six are dimmed and labelled *planned*, because they do not exist.
2. **`/access-explorer`** — starts on Doctor + `TREATMENT` → **ALLOW / 200**.
   - Change *only* the purpose to `PATIENT_ACCESS` → **DENY / 403**, and the UI
     names the field that caused it.
   - Change *only* the caller to the lab tech → **DENY / 403**, same purpose,
     different relationship.
   - Pick the patient with `PATIENT_ACCESS` → **ALLOW / 200** under a different
     policy.
3. **`/login`** — sign in as the lab tech to see the real MFA challenge.

### One endpoint was added for this UI

`POST|GET /api/demo/access-probe` — flagged explicitly, and the **only** backend
change. Nothing else was touched: no schema, no seed, no `guard()`, no
`lib/crypto`.

It exists because a browser holds one session cookie and the explorer has to act
as three callers. For a chosen persona it mints a real signed session token,
issues a **real HTTP request** to `/api/patients/:id`, and returns the real
status alongside the real `{policy, reason}`.

What is genuinely real: the session token (`issueSessionToken`), the HTTP verdict
(`guard()` runs in full — cookie verified, principal reloaded from Postgres, care
relationship resolved from Postgres, ABAC evaluated), and the reason
(`evaluate()` — the same function `guard()` calls). **No policy logic is
reimplemented in the frontend or in the probe.**

What it deliberately skips: the password and TOTP check before minting the
session. Authentication is a separate concern, demonstrated for real on
`/login` — and it is unavoidable here, since the seeded lab tech has MFA
enabled. The explorer page states this in the UI rather than implying the
personas logged in.

Containment, because minting a session without credentials is a backdoor if it
ever ships:

- hard-disabled unless `NODE_ENV` is `development` or `test` (404 otherwise),
- will only mint for the three seeded demo emails, by exact match,
- performs no database writes.

The reason is surfaced server-side rather than read out of the 403 body because
the patient route deliberately withholds it — a specific reason would confirm
whether a record exists. The explorer shows a *corroborated* badge when the live
HTTP verdict and the policy engine agree, so a divergence would be impossible to
miss.

---

## Medical records

Immutable, envelope-encrypted clinical records with versioned amendments.

### What is encrypted, and what is not

| Plaintext (queryable) | Encrypted (never queryable) |
| --- | --- |
| `patientId`, `organizationId`, `doctorId` | `diagnosis` |
| `version`, `recordType`, `timestamp` | `prescriptions[]` (medication, dose, frequency) |
| `contentHash`, `previousVersionId`, `createdBy` | `notes` |

The split is not arbitrary. The plaintext columns are exactly the routing
metadata `guard()` needs to reach an authorization decision — which patient,
which organization, which clinician — so **the policy runs without decrypting
anything**. Nothing clinically sensitive can be filtered, indexed or joined on.

Each record gets its own data key (see
[Cryptography design](#cryptography-design)), and the payload is sealed with
the row's own id as AES-GCM additional authenticated data, so a ciphertext
cannot be transplanted onto another row.

### Append-only, four ways

Project invariant: in-place clinical update must be *unexpressible*, not merely
discouraged. Four independent layers, so removing any one still leaves it
enforced:

1. **Service surface.** `lib/records` exports `createRecord`, `amendRecord`,
   `getRecord`, `listVersions`, `verifyStoredContentHash` — and nothing else.
   There is no argument anywhere that names a record to change. `amendRecord`
   takes an id only to read it as the predecessor; the write it performs is an
   INSERT.
2. **HTTP surface.** There is no `PUT` or `PATCH` on a record. Amending is
   `POST /api/records/:id/amend`, which returns **201 with a new id**.
3. **Encryption binding.** The row id is the AAD, so rewriting a payload would
   require a fresh encryption — which only the create path performs.
4. **Database trigger.** Postgres refuses any `UPDATE` touching a clinical or
   identity column, and refuses every `DELETE`:

```
$ psql -c "update medical_records set \"encryptedPayload\"='\xdead' where id=…"
ERROR:  medical_records is append-only: clinical and identity columns are
        immutable (id=…). Create a new version instead.

$ psql -c "delete from medical_records where id=…"
ERROR:  medical_records is append-only: DELETE is not permitted (id=…)
```

Two deliberate carve-outs in the trigger:

- **`previousHash`, `signature`, `signingKeyRef` are write-once** (`NULL` →
  value, never overwritten). The tamper-evidence migration has since made
  them `NOT NULL` and fills them before insert, so the carve-out is now
  unreachable; it is kept so a signature can never be silently swapped.
- **`TRUNCATE` is not covered.** It is a table-owner privilege the application
  role would not hold in production, and it remains the lawful route for
  retention and erasure. The tests use it to reset between runs, since `DELETE`
  is refused.

### Versioning

An amendment supplies the **full replacement payload, not a patch** — a patch
implies mutating something, and nothing is mutated. Every version stands alone
and decrypts independently.

```
v1 (10mg) ──previousVersionId── v2 (20mg) ──previousVersionId── v3
   ▲ still decrypts to 10mg, byte-identical, forever
```

A `@@unique` constraint on `previousVersionId` means a version can be
superseded at most once, so the chain stays linear and cannot fork into two
competing "latest" records. Re-amending a superseded version returns
**409 `NOT_LATEST_VERSION`**.

### Content hash

```
contentHash = sha256(canonicalize({
  record_id, patient_id, organization_id, doctor_id,
  version, timestamp, encrypted_payload_hash
}))
```

Two properties worth stating:

- It goes through `canonicalize()`, so key order and JSON round-trips cannot
  change it — a record can never fail its own integrity check for cosmetic
  reasons.
- It covers the hash of the **ciphertext**, not the plaintext. Integrity is
  therefore verifiable by anyone holding the row — an auditor, a backup
  checker, the hash-chain walker (`verifyChain`) — with no decryption and
  no KMS access. `getRecord` re-verifies it before returning any plaintext, so
  a tampered row is refused rather than silently trusted. Because the content
  hash is unsigned, `getRecord` also checks the signed record hash (see
  [Signing and chaining](#signing-and-chaining)).

The preimage uses snake_case field names, which appear nowhere else in the
codebase. That is intentional: it is an attestation format that will be signed
next, so it must stay stable independently of TypeScript or Prisma naming.

### API

| Method | Path | Action | Notes |
| --- | --- | --- | --- |
| POST | `/api/records` | `create` | Writes v1 |
| GET | `/api/records?patientId=…` | `list` | Metadata only, no decryption |
| GET | `/api/records/:id` | `read` | **Decrypts**; ABAC-gated |
| POST | `/api/records/:id/amend` | `update` | Returns **201** with a new id |
| GET | `/api/records/:id/versions` | `list` | History, metadata only |

All are Node runtime (`export const runtime = "nodejs"`) — they reach
`lib/crypto`, which must never enter the Edge bundle. All input is Zod-parsed.

Amending is authorized as `update` rather than `create`: although the write is
an insert, the caller is altering the clinical picture of an existing record,
and requiring the stronger permission is the conservative choice.

### Verified live

Against the running server and database, not just typecheck:

| Case | Result |
| --- | --- |
| doctor + `TREATMENT` | **200**, `treatment-relationship` |
| doctor + `RESEARCH` | **403** |
| doctor, no purpose header | **403** |
| unauthenticated | **401** |
| patient + `PATIENT_ACCESS` | **200**, `patient-self-access` |
| patient + `TREATMENT` | **403** |
| nonexistent record | **403** (indistinguishable from unauthorized) |
| amend 10mg → 20mg | **201**, v2; v1 still decrypts to 10mg |
| re-amend a superseded version | **409** `NOT_LATEST_VERSION` |
| `UPDATE`/`DELETE` via raw psql | refused by the trigger |

A dump of the whole table was grepped for `metformin`, `diabetes`, and the note
text: none present. Only ciphertext.

### Signing and chaining

As of the tamper-evidence milestone, `previousHash`, `signature` and
`signingKeyRef` are filled on every insert and are `NOT NULL`; see
[Tamper-evidence](#tamper-evidence). The **organization key signs**.
Per-clinician signing keys are explicitly future work.

**Every decrypting read checks the signature first.** Before `getRecord`
decrypts anything it (1) re-verifies `contentHash`, (2) recomputes the record
hash from the row's own fields and compares it with the stored `recordHash`,
and (3) verifies the Ed25519 signature (`verifyRecordSignature`) against that
recomputed hash under the org's key. If any check fails, a `RECORD_READ
FAILURE` event is committed, nothing is decrypted, and the caller gets the
same bare `DecryptionError` a failed decryption throws, which the route
answers as a flat 500. Callers cannot tell a tampered row from an
undecryptable one, or which check failed. The record id and reason are in the
audit event. The read does **not** walk the chain: it does not compare
`previousHash` with the predecessor's hash (that is `verifyChain`'s job),
although the signature covers `previousHash`, so that field cannot be edited
either. Tested in `src/lib/records/service.test.ts`: with the trigger
disabled (as in `demo:tamper`), the test flips one signature bit, and in a
second case relabels `recordType` and rewrites the stored `recordHash` so only
the signature can catch it. Both reads are refused with no payload and exactly
one FAILURE event.

Every create, amend and read is audited; see
[Audit log](#audit-log-srclibaudit). `getRecord` still returns its
`AccessDecisionEvent`, and now also commits the PHI-free RECORD_READ event
itself before decrypting.

---

## Tamper-evidence (`src/lib/chain`)

Every record is hashed, linked to its predecessor and signed with the org's
Ed25519 key **before** it is inserted, inside the transaction that locks the
org's chain head. "Unsigned" and "unchained" are not states a row can be in.
`verifyChain(orgId)` walks the chain from genesis using only public material
(the org public key and the stored rows, no decryption) and reports the first
broken link.

| Mechanism | Guarantees | Known limit |
| --- | --- | --- |
| Per-record signature | A row edited by someone without the org private key fails verification, even if they recompute every unsigned hash. | Checked against the org's **current** key only. Key rotation is not supported yet, so rotating the key would make every existing record fail. |
| Hash chain | Editing, removing or reordering a record mid-chain breaks every later link. | Deleting records from the **tail** leaves a shorter, internally valid chain. Only an anchor can expose it. |
| Signed anchor | An org-signed checkpoint over `(headHash, count)`; a recomputed or truncated chain no longer matches it. | Tail deletion is undetectable until the first anchor is signed, and for any records written after the latest anchor. Also checked against the current key only. |

Merkle batching is built (next section). Not built: key rotation / key history.

### `npm run demo:tamper`

Runs against the dev Postgres and the seeded hospital's real dev KMS key
(`db:up`, migrations and `db:seed` first). It:

1. writes a 3-record chain and signs an anchor over it;
2. **Attack 1:** as the table owner, disables the append-only trigger and
   backdates record #2, recomputing its unsigned `contentHash` so the
   prompt-3 integrity check still passes. `verifyChain` flags it;
3. **Attack 2:** recomputes every later hash and the chain head so the links
   are consistent again. `verifyChain` still fails, because the attacker
   cannot re-sign and the anchor no longer matches;
4. confirms the triggers are re-enabled and truncates the demo rows.

It **refuses to run if `medical_records`, `chain_heads`, `signed_anchors` or
any audit table already hold data**, because step 4 truncates them. (Its
record writes and anchor are audited too, so it truncates the audit tables
as well.)

---

## Merkle batching and unified verification (`src/lib/merkle`, `src/lib/integrity`)

### What a batch is

`sealMerkleBatch(orgId)` takes every record of the org chain that no batch
covers yet, up to the chain head as read **inside** the sealing transaction,
and builds a Merkle tree over their **stored `recordHash` values** in chain
order. The org key signs `{organizationId, batchSeq, fromChainSeq,
toChainSeq, leafCount, root, key}` (plus a domain string) through the KMS,
and the row goes into `merkle_batches`. Ranges are contiguous: batch *n*
starts at batch *n−1*'s end + 1. Nothing to seal is a no-op that writes no
batch and no audit event.

The tree is RFC 6962 style: split at the largest power of two below *n*, and
**never duplicate the last node** (Bitcoin's duplication gives `[a,b,c]` and
`[a,b,c,c]` the same root). Leaf and node hashes are domain-separated,
`sha256(0x00‖leaf)` and `sha256(0x01‖left‖right)`, so an interior node cannot
pose as a leaf. Leaves are a fixed 32 bytes. The two hash primitives live in
`lib/crypto/hash.ts` (`merkleLeafHash`, `merkleNodeHash`); `lib/merkle/tree.ts`
holds the arithmetic only.

### What it adds, honestly

| Attack (owner-level, triggers disabled) | Without batches | With a sealed batch |
| --- | --- | --- |
| Edit a record's content | per-record signature fails | also `MERKLE_LEAF_HASH_MISMATCH` or `MERKLE_ROOT_MISMATCH` |
| Recompute the whole chain after an edit | per-record signatures fail; the hash walk alone passes | `MERKLE_ROOT_MISMATCH`; if the batch root is rewritten too, `MERKLE_SIGNATURE_INVALID` |
| Delete a record mid-range | `SEQUENCE_GAP` / `BROKEN_LINK` | also `MERKLE_LEAF_COUNT_MISMATCH` |
| **Delete the newest records of a sealed range, with no chain anchor covering them** | **undetected**: a shorter chain is valid | **`MERKLE_LEAF_COUNT_MISMATCH`** |
| Delete records **after** the last batch (and after the last anchor) | undetected | **still undetected**: the open window, reported as `PENDING_BATCH` with a count |

So: a sealed batch catches deletion or alteration of records **inside the
sealed range even where no chain anchor covers them**, because it pins that
range's membership and count under a signature. Content edits were already
caught by per-record signatures, so for those the batch is a second witness.
Records after the last batch stay the open window until the next seal or
anchor. The batch also gives a compact root to publish externally, and
per-record inclusion proofs (`GET /api/records/:id/proof`).

### Locking (fixed order, extended)

`record chain head FOR SHARE` → `merkle_heads FOR UPDATE` → `audit_heads FOR UPDATE`.
The merkle head is slotted between the two existing locks; nothing takes them
in any other order. Share, not exclusive, on the record head: sealing does not
move it, only needs it stable until commit, and two sealers can share it while
serialising on the merkle head. (The record insert and head advance already
commit atomically, so the share lock buys stability and a uniform order. It is
not what makes the range complete.) The `MERKLE_BATCH_SEAL` audit event is in
the same transaction: if it fails, nothing commits.

`merkle_batches` is append-only (trigger refuses UPDATE and DELETE, so a
signature swap is refused), has `UNIQUE(org, batchSeq)`, `UNIQUE(org,
fromChainSeq)`, `UNIQUE(org, toChainSeq)`, `CHECK` on the range and
`leafCount`, and a BEFORE INSERT trigger that refuses a gapped or overlapping
range. `merkle_heads` is forward-only.

### `verifyEverything(orgId)`, `GET /api/organizations/:id/integrity`

One report over `verifyChain`, `verifyAuditChain` and the Merkle batches:
overall `verdict`, a section per component with its **first broken item**,
the failure codes seen, and `failures[]` mapping each code to the guarantee
it breaks (**integrity**: records unchanged and complete; **authenticity**:
made by the org key; **traceability**: the audit trail is intact). The full
code table is in the report as `failureCodeGuarantees`. Each batch is
checked for: signature (missing is INVALID), root **recomputed** from the
stored `recordHash` values of its range, each leaf's stored hash against its
row's recomputed hash, `leafCount` against the rows actually present, and
contiguity. It decrypts nothing (a test wraps the KMS and sees only
`getPublicKey`) and carries no patient id, clinician id, record type or
payload. Each component reads in its own snapshot, so under live traffic
the audit section can be a few events ahead of the record section.

### `npm run job:integrity`

For every org with a signing key: `signChainHeadIfAdvanced`,
`sealMerkleBatch`, `signAuditHeadIfAdvanced` (audit last, so it covers the
other two events). Each step is its own fail-closed transaction audited as
`SYSTEM`. It takes the same locks in the same order as live traffic, so it
is safe to run alongside it. It is **idempotent**: a second run with no new
activity writes nothing, not even an audit event. There is no scheduler
inside the Next server; run it from cron or a systemd timer.

After each commit, the checkpoint's `(hash, count)` goes to an
`ExternalAnchor`. Only `NoopExternalAnchor` exists (no network). The
interface is `publish(hash: AnchorDigest, count: number)`: two positional
parameters, and `AnchorDigest` is a brand that only a 64-hex SHA-256 value
can get, so record data cannot be passed by construction. It is checked again
at runtime.

---

## Audit log (`src/lib/audit`)

Same architecture as the record chain. Every audit event is signed by its
organisation's key (through the KMS) and hash-chained **before** insert, in
one transaction holding `SELECT ... FOR UPDATE` on the org's `audit_heads`
row. No unsigned or unchained event can exist in `audit_events`: the
attestation columns are `NOT NULL` with hex/length `CHECK`s,
`UNIQUE(org, seq)` and `UNIQUE(org, previousHash)` forbid forks, a trigger
refuses every `UPDATE`/`DELETE`, the head is forward-only, and
`audit_anchors` is append-only. There is no update/delete function and no
HTTP route that writes events. `TRUNCATE` (table owner) is the only deletion
path.

### What is logged

One event per request, by `guard()` at every decision point (401, 403,
admitted), plus the unguarded auth routes:

| Action | Where | Results |
| --- | --- | --- |
| `LOGIN`, `LOGIN_MFA` | login route | `SUCCESS`, `FAILURE` (wrong password, unknown email, code missing, code wrong) |
| `LOGOUT` | logout route | `SUCCESS`, `FAILURE` (no session) |
| `MFA_ENROLL`, `MFA_ACTIVATE` | `SUCCESS` inside the account change's transaction; guard for denials and failures | `SUCCESS`, `FAILURE`, `DENY` |
| `ACCOUNT_REGISTER` | register route, inside the user INSERT's transaction | `SUCCESS` |
| `SESSION_READ`, `PATIENT_PROFILE_READ`, `RECORD_LIST`, `RECORD_VERSIONS_LIST`, `RECORD_SIGNATURE_VERIFY`, `RECORD_CHAIN_VERIFY`, `AUDIT_CHAIN_VERIFY`, `AUDIT_LOG_LIST` | guard | `ALLOW`, `DENY`, `FAILURE` |
| `RECORD_READ` | `getRecord` (allow, deny, integrity failure); guard (pre-handler denials) | `ALLOW`, `DENY`, `FAILURE` |
| `RECORD_CREATE`, `RECORD_AMEND` | inside the record transaction; guard for denials and failures | `SUCCESS`, `DENY`, `FAILURE` |
| `RECORD_CHAIN_ANCHOR_SIGN`, `AUDIT_ANCHOR_SIGN` | inside the anchor transaction | `SUCCESS` |

`/api/demo/access-probe` is not special-cased: its inner request to
`/api/patients/:id` goes through `guard()` and is logged like any other.
Refused registrations (409/400/422) create nothing and are not audited.

### No PHI

An event holds exactly `actorUserId, actorRole, organizationId, action,
targetType, targetId, result, purpose, policy, reason, timestamp` plus chain
metadata. The input is a `.strict()` Zod schema: an extra key (a "metadata"
or "details" payload) is rejected, ids must be UUIDs (a non-UUID route
param is dropped, never written), and categorical fields are Postgres enums.
`policy` must be a slug and `reason` bounded printable ASCII, enforced by
`CHECK`s too. `reason` holds the policy engine's own strings (built from
roles, purposes and resource types) or a fixed authentication reason. The
email address of a login attempt is never stored; neither is `patientId` on
a record event. The tests dump every audit table and grep it for the
clinical strings, the patient's name, MRN and DOB, and the TOTP secret.

### Fail-closed, and lock order

- **Disclosure.** `getRecord` commits its `ALLOW` event before it decrypts.
  `guard()` writes the event for an admitted request after the handler
  builds its response but before returning it. If either write fails, the
  response is dropped and the caller gets **503 `AUDIT_UNAVAILABLE`**. Login
  writes its event before the session cookie exists.
- **Writes.** `createRecord` / `amendRecord` write their event inside the
  record's own transaction (`appendSignedRecord` now *requires* the audit
  context), so a failed audit write rolls back the record row and both heads.
  The same holds for both anchor kinds.
- **Lock order** is fixed: record chain head **first**, audit head
  **second**. Only the record append and `signChainHead` hold both, in that
  order, and nothing takes the audit head and then the record head. Reads
  touch only the audit head, so they never wait on record appends. Tested
  live, including holding each lock while creates and reads race.

### Which chain an event joins (a judgement call)

The **target's** organisation (the custodian: a read of org A's record goes
to org A's log), else the **actor's** organisation. If neither exists there
is no key to sign with. Examples: a login for an unknown email, a request
with no session, or a patient (patients belong to no org) reading their own
profile. Those events go to `audit_unattributed_events`: the same closed
PHI-free shape, append-only by trigger, but **not signed and not chained**.
That store is tamper-*resistant*, not tamper-*evident*, and no route exposes
it. An org that exists but has no signing key fails closed instead.

### Verification

`verifyAuditChain(orgId)` has the same semantics as `verifyChain`. It
recomputes every hash, checks every link and signature, compares the latest
`AuditAnchor`, and names the **first broken event**. A missing signature is
`SIGNATURE_MISSING` (invalid, never "unsigned"). Anchor `NONE` is not a
failure, but until a first anchor exists, deleting the newest events is
undetectable. `signAuditHead(orgId)` signs a checkpoint.

### `npm run demo:audit-tamper`

Against the dev DB and the hospital's real dev key. It writes real events (a
doctor login, a create, an allowed read, a lab tech's denied read, an
amendment) and signs an audit anchor. Then it rewrites the **denied read as
allowed** with the trigger disabled inside the attack transaction. It prints
`verifyAuditChain` (event #4 is first broken: `EVENT_HASH_MISMATCH,
SIGNATURE_INVALID`; anchor `HEAD_MISMATCH`). Next it recomputes the whole
audit chain and head, so the links pass but #4 onward fail their signatures
and the anchor still mismatches. Finally it truncates. It refuses to start
unless the audit and record tables are empty.

### Tests

- `src/lib/audit/audit.test.ts` (41 tests, live Postgres): clean chain,
  exactly-one-event per operation, closed shape, PHI grep, mid-chain tamper,
  full recompute, tail truncation, signature swap, app-role
  `UPDATE`/`DELETE`, fail-closed (Postgres made to refuse audit inserts by a
  test trigger), and concurrency including lock order.
- `src/app/api/audit.e2e.test.ts` (15 tests): every wired route over HTTP
  against a running server. Opt-in:
  `MEDREC_E2E_BASE_URL=http://localhost:3000 npx vitest run src/app/api/audit.e2e.test.ts`
  (skipped by plain `npm test`; refuses non-empty tables).
- `src/app/api/auth/account-audit.test.ts` (6 tests): MFA enrol, MFA activate
  and register commit atomically with their event. A forced audit failure
  leaves no change, and the retry succeeds.
- `src/app/api/auth/login/login-timing.test.ts` (3 tests): an unknown email
  does the same Argon2 and KMS-sign work as a wrong password.
- `src/lib/authz/consent-break-glass-policy.test.ts` (42 tests, pure): exact
  validity and expiry boundaries, every consent and break-glass negative, and
  a matrix proving `clinical-access` equals `treatment-relationship` whenever
  no grant is held.
- `src/app/api/consent-break-glass.test.ts` (53 tests, live Postgres, real
  route handlers): see [Consent and break-glass](#consent-and-break-glass-srclibconsent-srclibbreak-glass).

---

## Consent and break-glass (`src/lib/consent`, `src/lib/break-glass`)

A clinician can now reach a patient's chart in three ways, combined with OR:

1. an active **treatment relationship** (unchanged),
2. an active **patient consent** covering that grantee, purpose and record type,
3. an active **break-glass** grant (purpose `EMERGENCY`, `DOCTOR` only).

### Storage: event-sourced, append-only

| Table | Holds | Never |
| --- | --- | --- |
| `consent_grants` | patient, grantee (a user **xor** an organisation, CHECK), purposes (`TREATMENT`/`PAYMENT`/`OPERATIONS`), record types, `validFrom`, `validUntil` | updated or deleted |
| `consent_revocations` | at most one per grant (UNIQUE) | updated or deleted |
| `break_glass_grants` | doctor, org, ONE patient, reason category, the **envelope-encrypted** justification (AAD = row id), its hash, `reauthenticatedAt`, `grantedAt`, `expiresAt` | updated or deleted |
| `break_glass_revocations` | at most one per grant | updated or deleted |

A trigger (`access_grants_append_only`) refuses every UPDATE and DELETE on all
four tables, raw SQL included. TRUNCATE by the table owner is the only
deletion path, as for records. CHECKs make a break-glass row impossible with a
lifetime over 30 minutes or a re-authentication more than 5 minutes before the
grant. Migration: `20261130150000_consent_break_glass` (safe on empty tables;
earlier migrations untouched).

**Active** is computed at every decision, never stored and never expired by a
job: `validFrom <= now < validUntil` (until is exclusive) and no revocation
row. The decision-time clock is `src/lib/clock.ts`, injectable in tests
(refused in production). Only consent and break-glass read it.

### How it plugs into authorisation (no change to `guard()`)

The evaluator is deny-overrides, and `treatment-relationship` **denies** a
clinician with no care relationship. Adding a consent policy that ALLOWs
would therefore never work: the treatment denial always wins. So:

- **Facts.** `resolveRelationship()` (which `guard()` and `getRecord` already
  call) also loads the subject's consents and break-glass grants for that
  patient, and attaches them as `relationship.grants` **only when there are
  any**. With none, its result is byte-identical to before.
- **Composition.** `clinical-access` replaces `treatment-relationship` in
  `POLICIES`, with exactly its `appliesTo`. If treatment allows, that result
  is returned unchanged. Otherwise a consent or break-glass ALLOW is returned
  if one applies. Otherwise treatment's own denial is returned, same policy id
  and same reason. `guard.ts`, `abac.ts` and `treatment-relationship.ts` are
  unchanged. A test checks the equivalence across 500+ contexts.
- `rbac-ceiling` and `research-deidentification` still apply alongside it, so
  consent cannot give a role a capability it lacks: a lab tech with a consent
  still cannot read a `MedicalRecord`.
- Consent permits `read`/`list` only. A resource with no single record type
  (the record list, the patient profile) is covered only by a consent naming
  **all** record types, because it reveals all of them. The single-record
  read passes `recordType` to the policy, in both the route resolver and
  `getRecord`'s re-check.

### Break-glass gates

`POST /api/break-glass` requires, in order:

1. a session established with MFA (`requireMfa`),
2. the `break-glass` policy: `DOCTOR` in an organisation, purpose `EMERGENCY`,
   one named patient (lab tech, nurse and patient are refused, the first two
   by the RBAC ceiling),
3. a **fresh re-authentication**: the session's `reauthAt` claim, set only by
   `POST /api/auth/reauthenticate` after password **and** TOTP verify (the
   TOTP step is burned in the same transaction as its audit event), must be
   at most 5 minutes old. This is checked before the body is parsed. A refusal
   returns 401 `REAUTH_REQUIRED` and writes its own DENY event,
4. a strict Zod body: `patientId`, `reasonCategory` (closed enum),
   `justification` (10–2000 chars).

The grant lasts a fixed **30 minutes**. It covers that one patient, read/list
only, `EMERGENCY` only. Every read under it is its own `RECORD_READ` ALLOW
event with policy `break-glass` and a reason naming the grant id. The
doctor can end it early with a revocation row.

### Audit, fail-closed, PHI

- Grant and revoke (consent and break-glass) write their SUCCESS event **in
  the same transaction** as the INSERT, via a required audit hook built with
  `auditInTransaction`, the AccountAuditHook pattern (`lib/http/grant-audit.ts`).
  If the audit write fails, nothing commits and the caller gets 503. A
  revocation never takes effect unrecorded.
- Consent events are signed into the **grantee's** organisation chain, since
  the patient has no organisation and no key.
- The justification **may contain PHI**. It is envelope-encrypted on the
  grant row and appears in no audit event and no response, including the
  admin review. The `BREAK_GLASS_GRANT` event carries the reason category
  and `justification-sha256` (domain-separated, salted with the grant id).
  There is no decrypt path yet; reading justifications is future
  privacy-officer work.

### Tests (`src/app/api/consent-break-glass.test.ts`, live Postgres)

Active consent allows. Expired (exact boundary via the injected clock),
not-yet-valid, wrong purpose, wrong record type, revoked, wrong grantee,
another org's doctor, and list-without-all-types all deny. **Revocation race:**
six concurrent readers loop while the patient revokes. Typical run: 98–119
reads, about 25 finishing before the revoke committed, 6 in flight across it,
70–85 starting after it, **every one of those 403**. No 5xx, and exactly one
audit event per read. Break-glass: no MFA → 401, no re-auth → 401 + audited
DENY, re-auth 5 min + 1 ms old → 401 (exactly 5 min → allowed), lab tech /
nurse / patient / admin → 403, expires at exactly `expiresAt`, single patient,
single doctor, `EMERGENCY` only, each read a distinct event, early revoke by
owner only. **Fail-closed:** with Postgres refusing audit inserts, consent
grant, consent revoke, break-glass grant, break-glass revoke, re-auth, and
reads under consent and break-glass all return 503, with no row written and
no payload in the body. **Triggers:** raw UPDATE/DELETE refused on all four
tables. **PHI:** a known marker in the justification is absent from every
audit table and every consent/break-glass table (plaintext and hex). The
record chain and audit chains verify at the end.

### `npm run demo:consent`

Through the real service layer and policy engine, on the seeded hospital: a
consulting doctor (created for the demo, no care relationship) is denied. The
patient grants a 10-minute consent and the doctor reads (policy `consent`).
The same read at `validUntil` on a simulated clock is denied. The patient
revokes and the next read is denied. The doctor breaks the glass and reads
twice (policy `break-glass`). The audit trail is printed and both chains are
verified. Then everything is truncated. It refuses to start unless the record,
audit, consent and break-glass tables are empty. One stated shortcut: the
script has no session, so it passes `reauthenticatedAt: now`. Over HTTP only
`/api/auth/reauthenticate` can set it.

### Known limits

- **Consent is authenticated, not patient-signed.** The patient's MFA session
  creates it and its event is signed into the grantee org's chain, but
  patients hold no key. A table owner who disables the trigger could insert a
  consent the patient never gave. It would have no matching signed audit
  event (detectable, not preventable). Patient-held keys are future work.
- **Justification hash is guessable for short texts.** It is salted with the
  grant id, but the id is not secret, so someone holding the audit log who
  guesses a short justification exactly can confirm it. A keyed hash would
  need a KMS HMAC, which `lib/crypto` does not offer (and was out of scope to
  change).
- **Reads already in flight at the revoke.** A read whose decision was made
  before the revocation committed can still complete. Every read that
  *starts* after the commit is denied. That is the guarantee tested.
- **Break-glass reads do not re-check the session's MFA** (policies are pure
  and cannot see the session). It holds anyway in practice: break-glass
  requires the doctor to have MFA enabled, and an MFA-enabled account cannot
  log in without TOTP, so all of that doctor's sessions are MFA sessions.
- **The admin review route does not require MFA**, matching the existing
  audit-log review routes. Its output is PHI-free.
- No proxy/guardian consent, no RESEARCH consent (research still needs
  de-identified data), no consent for create/amend, no patient-facing
  "who accessed my record" view.

---

## Known limits

### Account changes and their audit events

Record create/amend, both anchor kinds and now **MFA enrol, MFA activate and
register** write their audit event **inside** the same database transaction
as the change, so neither can commit without the other. If the audit write
fails, the change rolls back, the caller gets 503 `AUDIT_UNAVAILABLE`, and
the same request retried later succeeds. These are all the account writes
(`src/lib/auth/service.ts`):

| Route | Guarded? | State changed | Audit event written | Failed audit write → |
| --- | --- | --- | --- | --- |
| `POST /api/auth/mfa/enroll` | yes | `users.mfaSecret` (new sealed seed), `mfaLastTimeStep = NULL` | `MFA_ENROLL SUCCESS`, **same transaction** as the seed write (refusals and failures still by `guard()`) | **503, nothing committed.** Any earlier pending seed is left byte-identical. Retry enrols normally. |
| `POST /api/auth/mfa/activate` | yes | `users.mfaEnabledAt` set, `mfaLastTimeStep` burned | `MFA_ACTIVATE SUCCESS`, **same transaction** as the activation (refusals and failures still by `guard()`) | **503, nothing committed.** MFA stays un-enforced and the time step unburned, so retrying with the **same code** succeeds (no 409). |
| `POST /api/auth/register` | no (unguarded) | `users` row created; session cookie issued | `ACCOUNT_REGISTER SUCCESS`, **same transaction** as the INSERT. Actor and target are the new account; no email is stored (the event has no field for it). Org accounts join their org's chain, org-less ones (patients) the unattributed store | **503, nothing committed, no cookie.** Retry registers normally (no 409 `EMAIL_TAKEN`). |
| `POST /api/auth/login` | no (unguarded) | on an MFA login, `users.mfaLastTimeStep` (TOTP replay burn); on outdated Argon2 params, `users.passwordHash` (rehash) | `LOGIN`/`LOGIN_MFA` by the route, **after** `login()` has committed both writes | **503, change committed** (unchanged). No session is issued. The TOTP code is burned (the user waits for the next one) and the rehash is harmless (same password). For an unattributed event, the dummy KMS sign runs after the event commits; if the KMS fails there, the caller gets 503 with the event already written. |
| `POST /api/auth/logout` | no (unguarded) | no database state (sessions are stateless JWTs; there is no revocation list). The cookie is cleared | `LOGOUT` by the route | 503, and the cookie is still cleared. Nothing is committed. |

How: `lib/auth` takes an optional `AccountAuditHook` (`write(tx, account)`
plus transaction options) and runs it inside its own `$transaction`, right
after the user write. The route builds the hook from lib/audit
(`auditInTransaction`; for the guarded routes `accountChangeAudit` in
`lib/http/account-audit.ts`, which writes field-for-field the event the
guard would have written) and calls `audit.markCommitted()` afterwards.
`lib/auth` never imports `lib/audit` (invariant 5), and `guard()` is
unchanged. Lock order: users row first, then audit head; nothing takes them
the other way round.

What is still not covered:
- Refused registrations (409, 400, 422) create nothing and are not audited.
- Registering into an organisation that has no signing key now **fails
  closed** (503) instead of succeeding unaudited.
- The login writes (TOTP burn, rehash) still commit before the event.
- `/api/demo/access-probe` only proxies a guarded GET and writes nothing. No
  other route writes.

Tested in `src/app/api/auth/account-audit.test.ts`: Postgres is made to
refuse audit inserts, and the account is checked unchanged after each 503.
The retry is then checked to succeed with exactly one event.

### Login timing

An unknown email performs the same CPU-bound operations as a wrong password
on an org account: one Argon2id evaluation (`dummyVerify`) and one KMS
Ed25519 sign. For an unknown email the sign is a dummy, made by
`equaliseSigningWork` with a throwaway per-process key and discarded.
`src/app/api/auth/login/login-timing.test.ts` runs the real route handler and
asserts the operation counts, not wall-clock time. What is **not**
equalised: a chained audit write makes about four more database round trips
than an unattributed one (head insert-if-absent, `FOR UPDATE`, key lookup,
head advance), and resolving an organisation is skipped entirely when there
is no candidate. Over a network those round trips are probably a larger
signal than the sign itself. The throwaway key is minted on the first
unattributed login in each process, which adds one keystore entry per process
start and makes that one login slower.

---

## Not yet built

This scaffold stops short of the platform's namesake features, which the model
is shaped to accept:

- **Key rotation** — signatures and anchors are verified against the org's
  current key only; there is no key history yet.
- **Patient-facing audit view** ("who accessed my record") — `PATIENT` holds
  `AuditLog:read` in the RBAC matrix, but no route or policy serves it.
- **Signed unattributed audit events** — needs a platform-level signing key.
- **Merkle batching** — batching record hashes for efficient inclusion proofs.
- **Reading break-glass justifications** — they are stored encrypted with no
  decrypt route; a privacy-officer review workflow is future work.
- **Session revocation** — tokens carry a `jti` but there is no deny-list.
- **Rate limiting** on login and MFA verification.
- **Tests for the rest of the authz layer.** The consent, break-glass and
  clinical-access policies have pure unit tests; the older policies are still
  covered only through the route and service tests.

## Notes on versions

- `create-next-app` installs **Next 16**, not 14. Next 16 renames `middleware.ts`
  to `proxy.ts` and warns on boot; the file still works, and it is kept at the
  requested name.
- **Prisma 7** requires a driver adapter (`@prisma/adapter-pg`), puts the
  datasource URL in `prisma7.config.ts` rather than `schema.prisma`, and emits
  the client into `src/generated/prisma` — so run `npm run db:generate` after a
  fresh clone.
- **otplib 13** is a rewrite with a functional API (`generateSecret`,
  `generateURI`, `verify`) rather than v12's `authenticator` singleton. It also
  enforces a 16-byte minimum seed, so RFC 6238's `JBSWY3DPEHPK3PXP` test vector
  (10 bytes) is rejected.
- **Vitest** needs `vite` installed explicitly here, because `--legacy-peer-deps`
  (required to work around an npm 11.4.2 arborist crash) skips peer deps.
- `npm audit` reports issues in `mysql2`/`deepmerge-ts`. Both are transitive
  dependencies of the **Prisma CLI** (a devDependency), not of anything that
  runs in production, and this project uses Postgres. The offered fix downgrades
  to Prisma 6, which would break the driver-adapter setup, so it is left alone.
- Password hashing uses `@node-rs/argon2` (prebuilt binaries, no compiler
  toolchain needed) rather than the `argon2` package. Same Argon2id algorithm.
