import { resolve } from "node:path";

import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: { "@": resolve(import.meta.dirname, "./src") },
  },
  test: {
    // lib/crypto is Node-only by design; there is nothing to test in a browser.
    environment: "node",
    include: ["src/**/*.test.ts"],
    // The record tests share one live Postgres and reset it with TRUNCATE.
    // Run files one at a time so one file's teardown cannot wipe another's
    // chain mid-test. Tests within a file still run in order, as before.
    fileParallelism: false,
    setupFiles: ["./vitest.setup.ts"],
  },
});
