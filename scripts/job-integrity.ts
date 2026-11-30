import "dotenv/config";

import { prisma } from "../src/lib/db";
import { runIntegrityJob } from "../src/lib/integrity";

/**
 * npm run job:integrity
 *
 * For every organisation with a signing key: sign a chain anchor, seal a
 * Merkle batch, sign an audit anchor. Each step is fail-closed, audited as
 * SYSTEM, safe to run alongside live traffic, and a no-op when there is
 * nothing new (see src/lib/integrity/job.ts).
 *
 * Meant to be invoked by an external scheduler (cron, systemd timer,
 * Kubernetes CronJob). There is deliberately no scheduler inside the Next
 * server. Exits 1 if any step failed.
 *
 * Output is ids, statuses, hashes and counts only.
 */
async function main() {
  const started = Date.now();
  const result = await runIntegrityJob();

  for (const org of result.organizations) {
    const fmt = (label: string, s: (typeof org)["chainAnchor"]) =>
      `  ${label.padEnd(13)} ${s.status}` +
      ("hash" in s ? ` count=${s.count} hash=${s.hash.slice(0, 16)}… published=${s.published}` : "") +
      ("error" in s ? ` ${s.error}` : "");
    console.log(`org ${org.organizationId}`);
    console.log(fmt("chain anchor", org.chainAnchor));
    console.log(fmt("merkle batch", org.merkleBatch));
    console.log(fmt("audit anchor", org.auditAnchor));
  }
  console.log(
    `job:integrity ${result.ok ? "OK" : "FAILED"}: ${result.organizations.length} organisation(s), ${Date.now() - started}ms`,
  );
  if (!result.ok) process.exitCode = 1;
}

main()
  .catch((error: unknown) => {
    console.error("job:integrity failed:", error instanceof Error ? error.message : error);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
