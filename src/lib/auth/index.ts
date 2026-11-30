export {
  activateMfa,
  beginMfaEnrolment,
  loadPrincipal,
  login,
  reauthenticate,
  register,
  type AccountAuditHook,
  type ActivateMfaResult,
  type LoginResult,
  type LoginSubject,
  type ReauthenticateResult,
  type Principal,
  type RegisterResult,
} from "./service";

export {
  clearedSessionCookie,
  isFreshlyReauthenticated,
  issueSessionToken,
  readSessionToken,
  REAUTH_MAX_AGE_MS,
  sessionCookie,
  SESSION_COOKIE_NAME,
  type SessionClaims,
} from "./session";

export {
  loginSchema,
  mfaActivateSchema,
  reauthenticateSchema,
  registerSchema,
  type LoginInput,
  type MfaActivateInput,
  type ReauthenticateInput,
  type RegisterInput,
} from "./schemas";
