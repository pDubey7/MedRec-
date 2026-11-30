/**
 * The project's capability inventory.
 *
 * `live` entries are backed by code that exists and is tested. `planned`
 * entries are NOT built — the UI renders them dimmed and labelled so this page
 * can never overstate progress. Moving something to `live` should require the
 * feature to actually exist.
 */

export interface Pillar {
  name: string;
  status: "live" | "planned";
  summary: string;
  /** How a sceptic could confirm it for themselves. */
  evidence: string;
}

export const PILLARS: ReadonlyArray<Pillar> = [
  {
    name: "Authentication",
    status: "live",
    summary:
      "Argon2id password hashing with rehash-on-login and timing equalisation: an unknown email does the same Argon2 and signing work as a wrong password. Limit: the signed audit write still makes a few more database round trips.",
    evidence: "Sign in on /login — the password is verified server-side.",
  },
  {
    name: "Multi-factor auth",
    status: "live",
    summary:
      "TOTP (RFC 6238) with QR enrolment, two-phase activation, and replay rejection.",
    evidence:
      "The lab tech account requires a code; a reused code is refused inside its own window.",
  },
  {
    name: "Sessions",
    status: "live",
    summary:
      "Short-lived signed JWT in an httpOnly cookie; role re-read from the database each request.",
    evidence: "Sign in, then call /api/me.",
  },
  {
    name: "Access control (RBAC + ABAC)",
    status: "live",
    summary:
      "Role ceiling plus a policy engine over care relationship, patient consent, break-glass and purpose-of-use, deny-by-default.",
    evidence: "The Access Explorer calls the real guarded endpoint.",
  },
  {
    name: "Cryptography library",
    status: "live",
    summary:
      "AES-256-GCM, envelope encryption, SHA-256 over canonical JSON, Ed25519 signing.",
    evidence: "lib/crypto tests plus 462 in all — run npm test.",
  },
  {
    name: "KMS boundary",
    status: "live",
    summary:
      "One master key, owned by a single provider. Signing keys stored only wrapped; no key extraction path.",
    evidence:
      "The seeded hospital holds a real kms:// signing key reference.",
  },
  {
    name: "Tamper-evident record storage",
    status: "live",
    summary:
      "Every record is hashed, chained and Ed25519-signed by the org key before insert, so no row can exist unsigned. Every decrypting read re-verifies the signature first; a tampered row is refused, audited, and nothing is decrypted. Limit: signatures are checked against the org's current key; key rotation is not yet supported.",
    evidence: "npm run demo:tamper — a backdated record fails verifyChain.",
  },
  {
    name: "Hash chain",
    status: "live",
    summary:
      "Each record commits to its predecessor's hash, so editing, removing or reordering a mid-chain record breaks every later link. Limit: deleting tail records leaves a shorter valid chain; only an anchor exposes it.",
    evidence:
      "npm run demo:tamper — verifyChain names the first broken link.",
  },
  {
    name: "Signed anchor",
    status: "live",
    summary:
      "An org-signed checkpoint over the chain head and count, so rewriting the whole unsigned chain is still caught. Limit: deleting tail records is undetectable until the first anchor is signed (and past the latest one); signatures are checked against the org's current key, so key rotation is not yet supported.",
    evidence:
      "npm run demo:tamper — a fully recomputed chain still fails the anchor check.",
  },
  {
    name: "Audit log",
    status: "live",
    summary:
      "Every guard() decision (allow and deny), login, MFA, logout, registration, record create/amend/read and anchor signing writes one PHI-free event, signed by the org key and hash-chained before insert, with signed audit anchors. Fail-closed: if the event cannot be committed, no clinical data is released and creates, amends, MFA enrol/activate and registration roll back. Limits: events with no resolvable organisation (unknown-email logins, no-session requests, a patient viewing their own profile) go to an append-only but unsigned, unchained store; tail deletion is undetectable until the first audit anchor; login's TOTP burn and password rehash commit before their event, so a failed audit write can leave those in place behind a 503; refused registrations are not audited; signatures are checked against the org's current key only; there is no patient-facing \"who accessed my record\" view.",
    evidence:
      "npm run demo:audit-tamper: a denied read rewritten as allowed is named as the first broken event, and a fully recomputed audit chain still fails its signatures and anchor.",
  },
  {
    name: "Consent management",
    status: "live",
    summary:
      "A patient, in an MFA session, grants a named clinician or a whole organisation access for chosen purposes and record types within a time window, and can revoke it. Grants and revocations are immutable rows (a trigger refuses UPDATE and DELETE). Whether a consent is active is decided at every request, with no expiry job, so a revocation takes effect on the very next read. Each grant and revoke is audited in the same transaction. Limit: consent is authenticated by the patient's session, not signed by the patient, because patients hold no key.",
    evidence:
      "npm run demo:consent: a consulting doctor is denied, reads under a consent (policy consent), and is denied again after the patient revokes.",
  },
  {
    name: "Break-glass emergency access",
    status: "live",
    summary:
      "A doctor with an MFA session who re-entered password and TOTP within the last 5 minutes can open a fixed 30-minute EMERGENCY grant for one patient, with a reason category and a justification. The justification is envelope-encrypted and never audited (only its hash is). The grant and every read under it are distinct signed audit events (policy break-glass), and an administrator can review grants afterwards. Lab techs, nurses and patients cannot invoke it. Limit: a short, guessable justification could be confirmed against its audit hash.",
    evidence:
      "npm run demo:consent, step 6: the grant and both emergency reads are flagged in the audit trail, and both chains verify.",
  },
  {
    name: "Merkle batching",
    status: "live",
    summary:
      "Org-signed Merkle roots over contiguous ranges of the record chain (RFC 6962 split, no last-node duplication, 0x00/0x01 domain separation), with per-record inclusion proofs. A sealed batch catches deletion or alteration of records inside its range even where no chain anchor covers them. Limit: records after the last batch are the open window, reported as PENDING_BATCH; deleting them stays undetectable until the next seal or anchor.",
    evidence:
      "POST /api/organizations/:id/integrity/seal, then GET /api/records/:id/proof. Deleting the newest sealed record passes verifyChain but fails the batch's leaf count.",
  },
  {
    name: "Unified verification",
    status: "live",
    summary:
      "One PHI-free verdict over the record chain, the audit chain and every Merkle batch, with the first broken item per component and each failure mapped to the guarantee it breaks (integrity, authenticity, traceability). Decrypts nothing.",
    evidence: "GET /api/organizations/:id/integrity as the hospital admin, purpose OPERATIONS.",
  },
  {
    name: "Scheduled anchoring",
    status: "live",
    summary:
      "npm run job:integrity signs a chain anchor, seals a batch and signs an audit anchor for every keyed org. Each step is fail-closed and audited as SYSTEM, safe alongside live traffic, and idempotent. Checkpoints go to an external-anchor interface that accepts only a hash and a count. Limit: only a no-op external anchor exists (no real publication), and scheduling is left to cron.",
    evidence: "Run npm run job:integrity twice: the second run reports UP_TO_DATE for every step.",
  },
];
