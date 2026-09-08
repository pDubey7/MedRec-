"use client";

import { AnimatePresence, motion } from "framer-motion";
import Image from "next/image";
import { useCallback, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import {
  Badge,
  Card,
  Divider,
  Mono,
  SectionLabel,
} from "@/components/ui/primitives";
import { cn } from "@/lib/ui/cn";
import { EASE_OUT, slideStep } from "@/lib/ui/motion";

/**
 * The real sign-in flow, against the real endpoints.
 *
 * Nothing here is simulated: the password goes to /api/auth/login where argon2
 * verifies it, a 401 MFA_REQUIRED genuinely means the account has TOTP
 * enrolled, and the QR code is generated server-side from a real seed that is
 * stored KMS-wrapped.
 */

type Step = "credentials" | "totp" | "signedIn" | "enrol";

interface SessionUser {
  id: string;
  email: string;
  role: string;
  organizationId: string | null;
  mfaEnabled: boolean;
}

interface Enrolment {
  secret: string;
  otpauthUrl: string;
  qrCodeDataUrl: string;
}

interface ApiError {
  code: string;
  message: string;
}

const SEEDED_ACCOUNTS = [
  { email: "doctor@medrec.local", note: "Doctor · no MFA" },
  { email: "patient@medrec.local", note: "Patient · no MFA" },
  { email: "labtech@medrec.local", note: "Lab tech · MFA enrolled" },
];

const DEV_PASSWORD = "correct-horse-battery-staple";

export function LoginFlow() {
  const [step, setStep] = useState<Step>("credentials");
  const [direction, setDirection] = useState<1 | -1>(1);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");

  const [user, setUser] = useState<SessionUser | null>(null);
  const [enrolment, setEnrolment] = useState<Enrolment | null>(null);

  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  /** Bumped on each error so the shake animation replays. */
  const [errorNonce, setErrorNonce] = useState(0);

  const totpInput = useRef<HTMLInputElement>(null);

  const goTo = useCallback((next: Step, dir: 1 | -1 = 1) => {
    setDirection(dir);
    setStep(next);
  }, []);

  const fail = useCallback((apiError: ApiError) => {
    setError(apiError);
    setErrorNonce((n) => n + 1);
  }, []);

  async function submitCredentials(event: React.FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);

    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const payload: unknown = await response.json();

      if (response.ok) {
        setUser((payload as { data: SessionUser }).data);
        goTo("signedIn");
        return;
      }

      const apiError = (payload as { error: ApiError }).error;

      // A real 401 from the real endpoint: this account has TOTP enrolled.
      if (apiError.code === "MFA_REQUIRED") {
        setError(null);
        goTo("totp");
        setTimeout(() => totpInput.current?.focus(), 260);
        return;
      }

      fail(apiError);
    } catch {
      fail({ code: "NETWORK", message: "Could not reach the API." });
    } finally {
      setPending(false);
    }
  }

  async function submitTotp(event: React.FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);

    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, totp }),
      });
      const payload: unknown = await response.json();

      if (response.ok) {
        setUser((payload as { data: SessionUser }).data);
        goTo("signedIn");
        return;
      }

      fail((payload as { error: ApiError }).error);
      setTotp("");
    } catch {
      fail({ code: "NETWORK", message: "Could not reach the API." });
    } finally {
      setPending(false);
    }
  }

  async function beginEnrolment() {
    setPending(true);
    setError(null);

    try {
      const response = await fetch("/api/auth/mfa/enroll", { method: "POST" });
      const payload: unknown = await response.json();

      if (!response.ok) {
        fail((payload as { error: ApiError }).error);
        return;
      }

      setEnrolment((payload as { data: Enrolment }).data);
      goTo("enrol");
    } catch {
      fail({ code: "NETWORK", message: "Could not reach the API." });
    } finally {
      setPending(false);
    }
  }

  async function activateMfa(event: React.FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);

    try {
      const response = await fetch("/api/auth/mfa/activate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ totp }),
      });
      const payload: unknown = await response.json();

      if (!response.ok) {
        fail((payload as { error: ApiError }).error);
        setTotp("");
        return;
      }

      setUser((current) => (current ? { ...current, mfaEnabled: true } : current));
      setTotp("");
      setEnrolment(null);
      goTo("signedIn", -1);
    } catch {
      fail({ code: "NETWORK", message: "Could not reach the API." });
    } finally {
      setPending(false);
    }
  }

  async function signOut() {
    await fetch("/api/auth/logout", { method: "POST" });
    setUser(null);
    setPassword("");
    setTotp("");
    setEnrolment(null);
    goTo("credentials", -1);
  }

  return (
    <div className="mx-auto w-full max-w-md">
      <StepIndicator step={step} />

      <Card className="mt-6 overflow-hidden">
        <div className="relative">
          <AnimatePresence mode="wait" initial={false} custom={direction}>
            <motion.div
              key={step}
              variants={slideStep(direction)}
              initial="hidden"
              animate="visible"
              exit="exit"
              className="p-6"
            >
              {step === "credentials" ? (
                <form onSubmit={submitCredentials} className="space-y-5">
                  <Header
                    title="Sign in"
                    subtitle="Password is verified with argon2id on the server."
                  />
                  <Field
                    label="Email"
                    type="email"
                    autoComplete="username"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="doctor@medrec.local"
                  />
                  <Field
                    label="Password"
                    type="password"
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                  />
                  <Button type="submit" loading={pending} className="w-full">
                    Continue
                  </Button>
                </form>
              ) : null}

              {step === "totp" ? (
                <form onSubmit={submitTotp} className="space-y-5">
                  <Header
                    title="Two-factor code"
                    subtitle={
                      <>
                        The server returned{" "}
                        <Mono className="text-[11.5px]">401 MFA_REQUIRED</Mono>{" "}
                        — this account has TOTP enrolled.
                      </>
                    }
                  />
                  <Field
                    ref={totpInput}
                    label="6-digit code"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    required
                    value={totp}
                    onChange={(e) =>
                      setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))
                    }
                    placeholder="000000"
                    className="text-center font-mono text-2xl tracking-[0.4em]"
                    hint="Codes are single-use — a replayed code is rejected even inside its 30s window."
                  />
                  <Button
                    type="submit"
                    loading={pending}
                    disabled={totp.length !== 6}
                    className="w-full"
                  >
                    Verify
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    className="w-full"
                    onClick={() => goTo("credentials", -1)}
                  >
                    Back
                  </Button>
                </form>
              ) : null}

              {step === "signedIn" && user ? (
                <div className="space-y-5">
                  <Header
                    title="Signed in"
                    subtitle="Session is a short-lived, signed, httpOnly cookie."
                  />
                  <dl className="space-y-2.5 text-[13.5px]">
                    <Detail label="email" value={user.email} />
                    <Detail label="role" value={user.role} />
                    <Detail
                      label="MFA"
                      value={user.mfaEnabled ? "enrolled" : "not enrolled"}
                    />
                  </dl>
                  <Divider />
                  <div className="space-y-2">
                    {!user.mfaEnabled ? (
                      <Button
                        variant="outline"
                        className="w-full"
                        loading={pending}
                        onClick={beginEnrolment}
                      >
                        Enrol an authenticator
                      </Button>
                    ) : null}
                    <Button variant="ghost" className="w-full" onClick={signOut}>
                      Sign out
                    </Button>
                  </div>
                </div>
              ) : null}

              {step === "enrol" && enrolment ? (
                <form onSubmit={activateMfa} className="space-y-5">
                  <Header
                    title="Scan to enrol"
                    subtitle="The seed is stored KMS-wrapped — the database never holds it in the clear."
                  />
                  <div className="flex justify-center">
                    <motion.div
                      initial={{ opacity: 0, scale: 0.95 }}
                      animate={{ opacity: 1, scale: 1 }}
                      transition={EASE_OUT}
                      className="rounded-xl bg-white p-3"
                    >
                      <Image
                        src={enrolment.qrCodeDataUrl}
                        alt="Authenticator QR code"
                        width={172}
                        height={172}
                        unoptimized
                      />
                    </motion.div>
                  </div>
                  <div>
                    <SectionLabel>Manual entry</SectionLabel>
                    <p className="mt-2 break-all font-mono text-[12px] text-ink-400">
                      {enrolment.secret}
                    </p>
                  </div>
                  <Field
                    label="Enter the code to activate"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    value={totp}
                    onChange={(e) =>
                      setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))
                    }
                    placeholder="000000"
                    className="text-center font-mono text-2xl tracking-[0.4em]"
                  />
                  <Button
                    type="submit"
                    loading={pending}
                    disabled={totp.length !== 6}
                    className="w-full"
                  >
                    Activate
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    className="w-full"
                    onClick={() => goTo("signedIn", -1)}
                  >
                    Cancel
                  </Button>
                </form>
              ) : null}
            </motion.div>
          </AnimatePresence>
        </div>

        <AnimatePresence>
          {error ? (
            <motion.div
              key={errorNonce}
              initial={{ opacity: 0, height: 0 }}
              animate={{
                opacity: 1,
                height: "auto",
                x: [0, -7, 6, -4, 0],
              }}
              exit={{ opacity: 0, height: 0 }}
              transition={{
                height: EASE_OUT,
                opacity: EASE_OUT,
                x: { duration: 0.36, ease: "easeOut" },
              }}
              className="overflow-hidden"
            >
              <div className="border-t border-deny-500/25 bg-deny-500/[0.08] px-6 py-3.5">
                <div className="flex items-start gap-2.5">
                  <Badge tone="deny">{error.code}</Badge>
                  <p className="pt-0.5 text-[13px] leading-relaxed text-deny-300">
                    {error.message}
                  </p>
                </div>
              </div>
            </motion.div>
          ) : null}
        </AnimatePresence>
      </Card>

      <Card muted className="mt-5 p-4">
        <SectionLabel>Seeded demo accounts</SectionLabel>
        <div className="mt-3 space-y-1.5">
          {SEEDED_ACCOUNTS.map((account) => (
            <button
              key={account.email}
              type="button"
              onClick={() => {
                setEmail(account.email);
                setPassword(DEV_PASSWORD);
                setError(null);
              }}
              disabled={step !== "credentials"}
              className={cn(
                "flex w-full items-center justify-between gap-3 rounded-md px-2 py-1.5 text-left",
                "transition-colors disabled:opacity-40",
                step === "credentials" && "hover:bg-ground-800/70",
              )}
            >
              <span className="font-mono text-[12.5px] text-ink-300">
                {account.email}
              </span>
              <span className="text-[11.5px] text-ink-600">{account.note}</span>
            </button>
          ))}
        </div>
        <p className="mt-3 text-[11.5px] text-ink-600">
          Development password:{" "}
          <Mono className="text-[11px]">{DEV_PASSWORD}</Mono>
        </p>
      </Card>
    </div>
  );
}

function Header({
  title,
  subtitle,
}: {
  title: string;
  subtitle: React.ReactNode;
}) {
  return (
    <div>
      <h1 className="text-xl font-semibold tracking-display text-ink-50">
        {title}
      </h1>
      <p className="mt-1.5 text-[13px] leading-relaxed text-ink-500">
        {subtitle}
      </p>
    </div>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline gap-3">
      <dt className="w-24 shrink-0 font-mono text-[11.5px] text-ink-600">
        {label}
      </dt>
      <dd className="text-ink-200">{value}</dd>
    </div>
  );
}

const STEPS: Array<{ id: Step; label: string }> = [
  { id: "credentials", label: "Password" },
  { id: "totp", label: "Second factor" },
  { id: "signedIn", label: "Session" },
];

function StepIndicator({ step }: { step: Step }) {
  const activeIndex = Math.max(
    0,
    STEPS.findIndex((s) => s.id === (step === "enrol" ? "signedIn" : step)),
  );

  return (
    <div className="flex items-center gap-2">
      {STEPS.map((entry, index) => {
        const done = index < activeIndex;
        const active = index === activeIndex;

        return (
          <div key={entry.id} className="flex flex-1 items-center gap-2">
            <div className="flex-1">
              <div className="h-1 overflow-hidden rounded-full bg-ground-800">
                <motion.div
                  initial={false}
                  animate={{ scaleX: done || active ? 1 : 0 }}
                  transition={EASE_OUT}
                  style={{ transformOrigin: "left" }}
                  className={cn(
                    "h-full rounded-full",
                    active ? "bg-accent-400" : "bg-accent-600/60",
                  )}
                />
              </div>
              <div
                className={cn(
                  "mt-2 text-[11px] transition-colors",
                  active ? "text-ink-200" : "text-ink-600",
                )}
              >
                {entry.label}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
