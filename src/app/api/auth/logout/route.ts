import { cookies } from "next/headers";

import { clearedSessionCookie } from "@/lib/auth";
import { noContent } from "@/lib/http/responses";

/**
 * POST /api/auth/logout
 *
 * Clears the session cookie. Sessions are stateless and short-lived, so there
 * is nothing server-side to tear down; a revocation list keyed on the token
 * `jti` is the natural extension if immediate global logout is needed.
 */
export async function POST() {
  (await cookies()).set(clearedSessionCookie());
  return noContent();
}
