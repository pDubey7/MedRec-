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
      "Argon2id password hashing with rehash-on-login and timing equalisation.",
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
      "Role ceiling plus a policy engine over care relationship and purpose-of-use, deny-by-default.",
    evidence: "The Access Explorer calls the real guarded endpoint.",
  },
  {
    name: "Cryptography library",
    status: "live",
    summary:
      "AES-256-GCM, envelope encryption, SHA-256 over canonical JSON, Ed25519 signing.",
    evidence: "146 unit tests — run npm test.",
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
    status: "planned",
    summary:
      "Encrypted medical records written with a content hash. Not built — no record model exists yet.",
    evidence: "Next milestone.",
  },
  {
    name: "Hash chain",
    status: "planned",
    summary:
      "Each record linking to its predecessor so removal or reordering is detectable.",
    evidence: "Depends on record storage.",
  },
  {
    name: "Signed anchor",
    status: "planned",
    summary:
      "Periodic organisation-signed checkpoint over the chain head. The signing primitives exist; nothing signs a record yet.",
    evidence: "Depends on the hash chain.",
  },
  {
    name: "Audit log",
    status: "planned",
    summary:
      "Durable record of every access decision. Decisions already carry {policy, reason}, but nothing persists them.",
    evidence: "Denials are currently only written to the server console.",
  },
  {
    name: "Consent management",
    status: "planned",
    summary:
      "Patient-granted, revocable, time-bounded access. The permission matrix reserves a share action with nothing behind it.",
    evidence: "Not started.",
  },
  {
    name: "Merkle batching",
    status: "planned",
    summary:
      "Batch record hashes into a Merkle tree for efficient inclusion proofs.",
    evidence: "Not started.",
  },
];
