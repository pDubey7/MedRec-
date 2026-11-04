import { NextResponse } from "next/server";
import type { z } from "zod";

/**
 * Uniform response envelopes.
 *
 * Error bodies carry a stable machine-readable `code` and a message that is
 * safe to show a caller — never an internal reason string that would leak
 * whether a record exists.
 */

export function ok<T>(data: T, init?: ResponseInit): NextResponse {
  return NextResponse.json({ data }, { status: 200, ...init });
}

export function created<T>(data: T): NextResponse {
  return NextResponse.json({ data }, { status: 201 });
}

export function noContent(): NextResponse {
  return new NextResponse(null, { status: 204 });
}

export function error(
  status: number,
  code: string,
  message: string,
  extra?: Record<string, unknown>,
): NextResponse {
  return NextResponse.json(
    { error: { code, message, ...extra } },
    { status },
  );
}

export function badRequest(message: string, extra?: Record<string, unknown>) {
  return error(400, "BAD_REQUEST", message, extra);
}

export function validationFailed(issues: z.core.$ZodIssue[]) {
  return error(422, "VALIDATION_FAILED", "Request body failed validation", {
    issues: issues.map((issue) => ({
      path: issue.path.join("."),
      message: issue.message,
    })),
  });
}

export function unauthorized(code = "UNAUTHENTICATED", message = "Authentication required") {
  return error(401, code, message);
}

export function forbidden(message = "You do not have access to this resource") {
  return error(403, "FORBIDDEN", message);
}

export function notFound(message = "Not found") {
  return error(404, "NOT_FOUND", message);
}

export function conflict(code: string, message: string) {
  return error(409, code, message);
}

export function serverError() {
  return error(500, "INTERNAL_ERROR", "Something went wrong");
}

/**
 * The audit trail could not be written, so the request was refused
 * (fail-closed). Nothing the request would have disclosed is in this body.
 */
export function auditUnavailable() {
  return error(
    503,
    "AUDIT_UNAVAILABLE",
    "The request could not be recorded in the audit log, so it was not performed",
  );
}
