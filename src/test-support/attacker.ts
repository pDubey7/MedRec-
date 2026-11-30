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
      'signed_anchors_append_only_trigger',
      'audit_events_append_only_trigger',
      'audit_heads_forward_only_trigger',
      'audit_anchors_append_only_trigger',
      'audit_unattributed_events_append_only_trigger',
      'merkle_batches_append_only_trigger',
      'merkle_batches_contiguous_trigger',
      'merkle_heads_forward_only_trigger'
    )
  `;
  return Object.fromEntries(rows.map((row) => [row.tgname, row.tgenabled]));
}

/**
 * The same owner-level attacker, against the audit tables: disables the
 * audit_events append-only trigger and the audit_heads forward-only trigger
 * inside one transaction, runs the attack, re-enables them.
 */
export async function asAuditTableOwner(
  attack: (tx: Prisma.TransactionClient) => Promise<void>,
): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe(
      "ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only_trigger",
    );
    await tx.$executeRawUnsafe(
      "ALTER TABLE audit_heads DISABLE TRIGGER audit_heads_forward_only_trigger",
    );
    await attack(tx);
    await tx.$executeRawUnsafe(
      "ALTER TABLE audit_heads ENABLE TRIGGER audit_heads_forward_only_trigger",
    );
    await tx.$executeRawUnsafe(
      "ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only_trigger",
    );
  });
}

/**
 * Makes every audit INSERT fail, for real, in Postgres: a BEFORE INSERT
 * trigger that raises, on both audit event tables. Used to prove the
 * fail-closed behaviour without mocks. Always removed in `finally`.
 *
 * Only for use while no other process writes audit events you care about:
 * the trigger is global, so a running dev server's audit writes fail too
 * (which is exactly what the HTTP fail-closed check relies on).
 */
export async function withAuditWritesFailing<T>(run: () => Promise<T>): Promise<T> {
  await prisma.$executeRawUnsafe(`
    CREATE OR REPLACE FUNCTION test_audit_insert_fails() RETURNS TRIGGER AS $$
    BEGIN
      RAISE EXCEPTION 'TEST: audit storage unavailable';
    END;
    $$ LANGUAGE plpgsql;
  `);
  await prisma.$executeRawUnsafe(
    "CREATE TRIGGER test_audit_insert_fails BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION test_audit_insert_fails()",
  );
  await prisma.$executeRawUnsafe(
    "CREATE TRIGGER test_audit_insert_fails BEFORE INSERT ON audit_unattributed_events FOR EACH ROW EXECUTE FUNCTION test_audit_insert_fails()",
  );
  try {
    return await run();
  } finally {
    await prisma.$executeRawUnsafe("DROP TRIGGER IF EXISTS test_audit_insert_fails ON audit_events");
    await prisma.$executeRawUnsafe(
      "DROP TRIGGER IF EXISTS test_audit_insert_fails ON audit_unattributed_events",
    );
    await prisma.$executeRawUnsafe("DROP FUNCTION IF EXISTS test_audit_insert_fails()");
  }
}

/** Every row of every audit table, as JSON text (bytea as hex), for grepping. */
export async function dumpAuditTables(): Promise<string> {
  const rows = await prisma.$queryRaw<{ dump: string | null }[]>`
    SELECT concat_ws(E'\n',
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM audit_events t),
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM audit_unattributed_events t),
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM audit_heads t),
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM audit_anchors t)
    ) AS dump
  `;
  return rows[0]?.dump ?? "";
}

/**
 * The same owner-level attacker, against the Merkle tables: disables the
 * merkle_batches append-only trigger and the merkle_heads forward-only
 * trigger inside one transaction, runs the attack, re-enables them. (The
 * contiguity trigger is INSERT-only and is left on.)
 */
export async function asMerkleTableOwner(
  attack: (tx: Prisma.TransactionClient) => Promise<void>,
): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe(
      "ALTER TABLE merkle_batches DISABLE TRIGGER merkle_batches_append_only_trigger",
    );
    await tx.$executeRawUnsafe(
      "ALTER TABLE merkle_heads DISABLE TRIGGER merkle_heads_forward_only_trigger",
    );
    await attack(tx);
    await tx.$executeRawUnsafe(
      "ALTER TABLE merkle_heads ENABLE TRIGGER merkle_heads_forward_only_trigger",
    );
    await tx.$executeRawUnsafe(
      "ALTER TABLE merkle_batches ENABLE TRIGGER merkle_batches_append_only_trigger",
    );
  });
}

/** Every row of every Merkle table, as JSON text (bytea as hex), for grepping. */
export async function dumpMerkleTables(): Promise<string> {
  const rows = await prisma.$queryRaw<{ dump: string | null }[]>`
    SELECT concat_ws(E'\n',
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM merkle_batches t),
      (SELECT string_agg(row_to_json(t)::text, E'\n') FROM merkle_heads t)
    ) AS dump
  `;
  return rows[0]?.dump ?? "";
}
