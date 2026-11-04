import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import "dotenv/config";

/**
 * Tests get their own master key and their own throwaway keystore.
 *
 * `src/lib/env.ts` validates the environment at module load, so these must be
 * set before any application module is imported — hence a setup file rather
 * than per-test assignment.
 *
 * A fresh random master key per run also proves the library depends on nothing
 * but this variable: if some module had smuggled in its own key, these tests
 * would fail.
 *
 * `.env` is loaded first, purely so DATABASE_URL points at the running dev
 * Postgres for the record integration tests. The KMS assignments below are
 * unconditional and therefore still win, keeping crypto tests isolated from
 * whatever key the developer happens to have configured.
 */

// `@types/node` marks NODE_ENV readonly; this is the supported way to set it.
const mutableEnv = process.env as Record<string, string | undefined>;

mutableEnv.NODE_ENV = "test";
mutableEnv.DATABASE_URL ??= "postgresql://unused:unused@localhost:5435/unused";
mutableEnv.SESSION_SECRET ??= randomBytes(48).toString("base64");

mutableEnv.KMS_MASTER_KEY = randomBytes(32).toString("base64");
mutableEnv.KMS_KEYSTORE_PATH = join(
  mkdtempSync(join(tmpdir(), "medrec-kms-")),
  "keystore.json",
);
