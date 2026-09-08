import { NextResponse, type NextRequest } from "next/server";

import { readSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth/session";

/**
 * Edge middleware: a cheap first gate, not the access-control decision.
 *
 * Middleware runs on the Edge runtime, where Prisma is unavailable, so it can
 * only check that a session cookie carries a valid signature and has not
 * expired. It deliberately makes no resource-level judgement — that requires
 * database facts and happens in `guard()` inside the route handler.
 *
 * Treat this as defence in depth: removing it must never grant access.
 */

/** Route prefixes that require a session. Everything else is public. */
const PROTECTED_PREFIXES = ["/api/me", "/api/patients", "/api/auth/mfa", "/dashboard"];

/** Carved out because they are how an unauthenticated user obtains a session. */
const PUBLIC_API_ROUTES = [
  "/api/auth/register",
  "/api/auth/login",
  "/api/auth/logout",
];

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  if (PUBLIC_API_ROUTES.includes(pathname)) {
    return NextResponse.next();
  }

  const isProtected = PROTECTED_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
  if (!isProtected) {
    return NextResponse.next();
  }

  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  const claims = token ? await readSessionToken(token) : null;

  if (!claims) {
    if (pathname.startsWith("/api/")) {
      return NextResponse.json(
        { error: { code: "UNAUTHENTICATED", message: "Authentication required" } },
        { status: 401 },
      );
    }

    const loginUrl = new URL("/login", request.url);
    loginUrl.searchParams.set("next", pathname);
    return NextResponse.redirect(loginUrl);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/api/:path*", "/dashboard/:path*"],
};
