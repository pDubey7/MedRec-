import { hash, verify } from "@node-rs/argon2";

/**
 * Argon2id parameters, following the OWASP Password Storage Cheat Sheet
 * baseline (19 MiB memory, 2 iterations, 1 lane).
 *
 * `@node-rs/argon2` defaults to Argon2id already; the values are written out
 * explicitly so that changing them is a deliberate, reviewable act. The
 * resulting PHC string embeds these parameters, so raising them later does not
 * invalidate existing hashes — see `needsRehash`.
 */
const ARGON2_OPTIONS = {
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
  outputLen: 32,
} as const;

export async function hashPassword(plaintext: string): Promise<string> {
  return hash(plaintext, ARGON2_OPTIONS);
}

/**
 * Verifies a password against a stored PHC hash.
 *
 * Returns `false` rather than throwing on a malformed hash so that a corrupt
 * row cannot be distinguished from a wrong password by an attacker.
 */
export async function verifyPassword(
  storedHash: string,
  plaintext: string,
): Promise<boolean> {
  try {
    return await verify(storedHash, plaintext, ARGON2_OPTIONS);
  } catch {
    return false;
  }
}

/**
 * True when `storedHash` was produced with weaker parameters than the current
 * policy, meaning it should be transparently upgraded on next successful login.
 */
export function needsRehash(storedHash: string): boolean {
  const memoryMatch = /\$m=(\d+)/.exec(storedHash);
  const timeMatch = /,t=(\d+)/.exec(storedHash);
  const parallelismMatch = /,p=(\d+)/.exec(storedHash);

  if (!memoryMatch || !timeMatch || !parallelismMatch) {
    return true;
  }

  return (
    Number(memoryMatch[1]) < ARGON2_OPTIONS.memoryCost ||
    Number(timeMatch[1]) < ARGON2_OPTIONS.timeCost ||
    Number(parallelismMatch[1]) < ARGON2_OPTIONS.parallelism
  );
}

/**
 * Burns roughly the same CPU as a real verification.
 *
 * Called when an account does not exist, so that "unknown email" and "wrong
 * password" take comparable time and cannot be told apart by a timing oracle.
 */
export async function dummyVerify(): Promise<void> {
  await hash("timing-equalisation-placeholder", ARGON2_OPTIONS);
}
