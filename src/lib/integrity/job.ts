import { signAuditHeadIfAdvanced } from "@/lib/audit";
import { signChainHeadIfAdvanced } from "@/lib/chain";
import { prisma } from "@/lib/db";
import { sealMerkleBatch } from "@/lib/merkle";

import {
  anchorDigest,
  NoopExternalAnchor,
  publishCheckpoint,
  type ExternalAnchor,
} from "./external-anchor";

/**
 * The scheduled integrity job (`npm run job:integrity`).
 *
 * For every organisation with a signing key, in this order:
 *
 *   1. chain anchor   signChainHeadIfAdvanced  (record head lock, audit head)
 *   2. Merkle batch   sealMerkleBatch          (record head SHARE, merkle head, audit head)
 *   3. audit anchor   signAuditHeadIfAdvanced  (audit head)
 *
 * The audit anchor goes last so that it covers the audit events the first
 * two steps wrote. Each step is its own transaction, fail-closed (its audit
 * event commits with it or not at all) and audited with actor SYSTEM.
 *
 * SAFE UNDER LIVE TRAFFIC. Each step takes the same row locks, in the same
 * global order, as the request paths it races (record head, then merkle
 * head, then audit head), so it cannot deadlock against them; it only
 * queues behind them.
 *
 * IDEMPOTENT. Each step decides under its lock whether there is anything new
 * to sign. A second run with no traffic in between writes nothing at all: no
 * anchor, no batch, no audit event. Two concurrent runs produce one of each
 * plus no-ops.
 *
 * After each commit, the new checkpoint's (hash, count) is handed to the
 * external anchor (NoopExternalAnchor by default: no network). Publication
 * is after commit and best-effort; a failure there is reported, and does not
 * undo the signed checkpoint.
 *
 * There is no in-process scheduler inside the Next server. Run this from
 * cron / a systemd timer / a Kubernetes CronJob.
 */

export type StepOutcome =
  | { status: "SIGNED" | "SEALED"; hash: string; count: number; published: boolean }
  | { status: "UP_TO_DATE" }
  | { status: "FAILED"; error: string };

export interface OrgJobResult {
  organizationId: string;
  chainAnchor: StepOutcome;
  merkleBatch: StepOutcome;
  auditAnchor: StepOutcome;
}

export interface JobResult {
  organizations: OrgJobResult[];
  ok: boolean;
}

function describe(error: unknown): string {
  // Class name and message only: no row contents ever appear in these.
  return error instanceof Error ? `${error.name}: ${error.message}` : "Unknown error";
}

async function step(
  run: () => Promise<{ hash: string; count: number; status: "SIGNED" | "SEALED" } | null>,
  external: ExternalAnchor,
): Promise<StepOutcome> {
  let done: { hash: string; count: number; status: "SIGNED" | "SEALED" } | null;
  try {
    done = await run();
  } catch (error) {
    return { status: "FAILED", error: describe(error) };
  }
  if (!done) return { status: "UP_TO_DATE" };

  let published = false;
  try {
    await publishCheckpoint(external, anchorDigest(done.hash), done.count);
    published = true;
  } catch {
    published = false;
  }
  return { ...done, published };
}

export async function runIntegrityJob(
  options: { externalAnchor?: ExternalAnchor; organizationIds?: string[] } = {},
): Promise<JobResult> {
  const external = options.externalAnchor ?? new NoopExternalAnchor();

  const orgs = await prisma.organization.findMany({
    where: {
      publicKeyRef: { not: null },
      ...(options.organizationIds ? { id: { in: options.organizationIds } } : {}),
    },
    select: { id: true },
    orderBy: { createdAt: "asc" },
  });

  const organizations: OrgJobResult[] = [];
  for (const { id } of orgs) {
    const chainAnchor = await step(async () => {
      const anchor = await signChainHeadIfAdvanced(id);
      return anchor && { status: "SIGNED", hash: anchor.headHash, count: anchor.count };
    }, external);

    const merkleBatch = await step(async () => {
      const result = await sealMerkleBatch(id);
      return result.sealed
        ? { status: "SEALED", hash: result.batch.root, count: result.batch.leafCount }
        : null;
    }, external);

    const auditAnchor = await step(async () => {
      const anchor = await signAuditHeadIfAdvanced(id);
      return anchor && { status: "SIGNED", hash: anchor.headHash, count: anchor.count };
    }, external);

    organizations.push({ organizationId: id, chainAnchor, merkleBatch, auditAnchor });
  }

  const ok = organizations.every((o) =>
    [o.chainAnchor, o.merkleBatch, o.auditAnchor].every((s) => s.status !== "FAILED"),
  );
  return { organizations, ok };
}
