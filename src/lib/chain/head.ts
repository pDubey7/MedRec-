import { Prisma } from "@/generated/prisma/client";
import { sign } from "@/lib/crypto";

import { GENESIS_HASH } from "./record-hash";

export class ChainError extends Error {
  constructor(
    message: string,
    readonly code: "ORGANIZATION_NOT_FOUND" | "NO_SIGNING_KEY" | "HEAD_INVARIANT",
  ) {
    super(message);
    this.name = "ChainError";
  }
}

export interface LockedHead {
  headHash: string;
  count: number;
}

/**
 * Locks an organisation's chain head for the rest of the transaction.
 *
 * Two steps, because FOR UPDATE can only lock a row that exists:
 *
 *   1. INSERT the genesis head with ON CONFLICT DO NOTHING. If two
 *      transactions race to create the first record of a new org chain, the
 *      second blocks on the primary-key index until the first commits, then
 *      does nothing. Exactly one genesis row is ever created.
 *   2. SELECT ... FOR UPDATE. Every appender for this org queues here, so
 *      predecessor selection is serialised. Appends for different orgs lock
 *      different rows and do not contend.
 *
 * Only one row lock is ever taken per transaction (the head), always in the
 * same order, so this cannot deadlock against another append.
 */
export async function lockChainHead(
  tx: Prisma.TransactionClient,
  organizationId: string,
): Promise<LockedHead> {
  await tx.$executeRaw`
    INSERT INTO "chain_heads" ("organizationId", "headHash", "count", "updatedAt")
    VALUES (${organizationId}::uuid, ${GENESIS_HASH}, 0, now())
    ON CONFLICT ("organizationId") DO NOTHING
  `;

  const rows = await tx.$queryRaw<LockedHead[]>`
    SELECT "headHash", "count"
    FROM "chain_heads"
    WHERE "organizationId" = ${organizationId}::uuid
    FOR UPDATE
  `;

  const head = rows[0];
  if (!head) {
    // Unreachable unless the row vanished between the two statements, which
    // the forward-only trigger forbids.
    throw new ChainError(
      `Chain head for ${organizationId} could not be locked`,
      "HEAD_INVARIANT",
    );
  }
  return head;
}

export interface OrgSigningKey {
  keyRef: string;
  keyVersion: number;
}

/**
 * The organisation's signing key reference, read inside the caller's
 * transaction. Fails closed: no key means no record, never an unsigned one.
 */
export async function requireOrgSigningKey(
  tx: Prisma.TransactionClient,
  organizationId: string,
): Promise<OrgSigningKey> {
  const org = await tx.organization.findUnique({
    where: { id: organizationId },
    select: { publicKeyRef: true, signingKeyVersion: true },
  });

  if (!org) {
    throw new ChainError(
      `Organization ${organizationId} not found`,
      "ORGANIZATION_NOT_FOUND",
    );
  }
  if (!org.publicKeyRef) {
    throw new ChainError(
      `Organization ${organizationId} has no signing key`,
      "NO_SIGNING_KEY",
    );
  }

  return { keyRef: org.publicKeyRef, keyVersion: org.signingKeyVersion };
}

/** Signs a 32-byte digest through the KMS. The private key never leaves it. */
export async function signDigest(keyRef: string, digest: Buffer): Promise<Buffer> {
  const signature = await sign(keyRef, digest);
  return Buffer.from(signature.value, "base64");
}

/**
 * Settings for the transactions that hold the head lock.
 *
 * Appends for one org are serialised, so under contention a caller waits for
 * every append queued ahead of it. The defaults (2s to start, 5s to finish)
 * are tight for that; these leave headroom without letting a stuck
 * transaction hold the lock indefinitely.
 */
export const CHAIN_TX_OPTIONS = {
  isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted,
  maxWait: 15_000,
  timeout: 20_000,
} as const;

/** Prisma's Bytes input wants a Uint8Array over a plain ArrayBuffer. */
export function toBytes(buffer: Uint8Array): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(buffer.byteLength));
  bytes.set(buffer);
  return bytes;
}
