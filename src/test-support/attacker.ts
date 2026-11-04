import type { Prisma } from "@/generated/prisma/client";
import { prisma } from "@/lib/db";

/**
 * Simulates an attacker with table-OWNER access to Postgres (a DBA, a stolen
 * owner credential, someone with a restored backup).
 *
 * Such an attacker can disable triggers, so the append-only layer does not
 * stop them. Tamper-EVIDENCE is what is left: the edit must still be detected.
 *
 * The triggers are disabled and re-enabled INSIDE one transaction. ALTER
 * TABLE is transactional in Postgres and takes an ACCESS EXCLUSIVE lock, so
 * no other session ever sees the table with its trigger off, and a failure
 * part-way rolls the disable back too.
 *
 * Test/demo tooling only. Nothing under src/lib or src/app imports it.
 */
export async function asTableOwner(
  attack: (tx: Prisma.TransactionClient) => Promise<void>,
): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe(
      "ALTER TABLE medical_records DISABLE TRIGGER medical_records_append_only_trigger",
    );
    await tx.$executeRawUnsafe(
      "ALTER TABLE chain_heads DISABLE TRIGGER chain_heads_forward_only_trigger",
    );

    await attack(tx);

    await tx.$executeRawUnsafe(
      "ALTER TABLE chain_heads ENABLE TRIGGER chain_heads_forward_only_trigger",
    );
    await tx.$executeRawUnsafe(
      "ALTER TABLE medical_records ENABLE TRIGGER medical_records_append_only_trigger",
    );
  });
}

/** 'O' = enabled (origin). Used to prove the triggers were restored. */
export async function triggerStates(): Promise<Record<string, string>> {
  const rows = await prisma.$queryRaw<{ tgname: string; tgenabled: string }[]>`
    SELECT tgname, tgenabled::text AS tgenabled
    FROM pg_trigger
    WHERE tgname IN (
      'medical_records_append_only_trigger',
      'chain_heads_forward_only_trigger',
      'signed_anchors_append_only_trigger'
    )
  `;
  return Object.fromEntries(rows.map((row) => [row.tgname, row.tgenabled]));
}
