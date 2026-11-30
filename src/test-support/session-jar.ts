import { AsyncLocalStorage } from "node:async_hooks";

/**
 * A per-request stand-in for `next/headers` cookies(), for tests that run the
 * real route handlers in-process.
 *
 * account-audit.test.ts uses one global jar, which is fine for sequential
 * requests. The consent concurrency test fires reads as one user while a
 * different user revokes, so each request needs its OWN session: the token
 * lives in an AsyncLocalStorage scope that follows the request through every
 * await, including the handler's own cookies() calls.
 *
 * Test tooling only. Nothing under src/lib or src/app imports it.
 */

export interface SessionJar {
  token: string | null;
  /** Cookies the handler set, in order. */
  set: Array<{ name: string; value: string }>;
}

const storage = new AsyncLocalStorage<SessionJar>();

export async function withSession<T>(
  token: string | null,
  run: () => Promise<T>,
): Promise<{ result: T; jar: SessionJar }> {
  const jar: SessionJar = { token, set: [] };
  const result = await storage.run(jar, run);
  return { result, jar };
}

/** What the mocked `cookies()` resolves to. */
export function cookieStore() {
  const jar = storage.getStore();
  return {
    get(name: string) {
      return jar?.token ? { name, value: jar.token } : undefined;
    },
    set(cookie: { name: string; value: string }) {
      jar?.set.push({ name: cookie.name, value: cookie.value });
    },
  };
}
