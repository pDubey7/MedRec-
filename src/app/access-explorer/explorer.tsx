"use client";

import { AnimatePresence, motion } from "framer-motion";
import { useCallback, useEffect, useRef, useState } from "react";

import { Spinner } from "@/components/ui/button";
import {
  Badge,
  Card,
  Divider,
  Mono,
  PageTitle,
  SectionLabel,
} from "@/components/ui/primitives";
import { cn } from "@/lib/ui/cn";
import { EASE_OUT, fadeUp, SPRING, stagger } from "@/lib/ui/motion";

import type { ProbeCatalog, ProbeResult, PurposeOption } from "./types";

/**
 * A window onto the real `guard()`.
 *
 * Every verdict on this page is the status code of an actual HTTP request to
 * the real patient endpoint. The policy is NOT reimplemented here — this
 * component knows nothing about roles, relationships or purposes beyond how to
 * render what the server sent back.
 */

type PurposeChoice = PurposeOption | null;

/** Which input changed between two probes — drives the "cause" highlight. */
type ChangedField = "persona" | "purpose" | null;

export function AccessExplorer() {
  const [catalog, setCatalog] = useState<ProbeCatalog | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);

  const [persona, setPersona] = useState<string | null>(null);
  const [purpose, setPurpose] = useState<PurposeChoice>("TREATMENT");

  const [result, setResult] = useState<ProbeResult | null>(null);
  const [pending, setPending] = useState(false);
  const [probeError, setProbeError] = useState<string | null>(null);

  const [changed, setChanged] = useState<ChangedField>(null);
  const [flipped, setFlipped] = useState(false);

  const previous = useRef<{
    persona: string | null;
    purpose: PurposeChoice;
    allowed: boolean | null;
  }>({ persona: null, purpose: null, allowed: null });

  /**
   * Runs one probe: a real POST that makes the server issue a real GET to the
   * guarded patient route. Declared before the loader below so the initial
   * probe can call it directly rather than through a ref.
   */
  const probe = useCallback(
    async (nextPersona: string, nextPurpose: PurposeChoice) => {
      setPending(true);
      setProbeError(null);

      try {
        const response = await fetch("/api/demo/access-probe", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            persona: nextPersona,
            purpose: nextPurpose,
          }),
          cache: "no-store",
        });

        const payload: unknown = await response.json();

        if (!response.ok) {
          setProbeError(
            (payload as { error?: { message?: string } }).error?.message ??
              "The probe request failed",
          );
          setResult(null);
          return;
        }

        const data = (payload as { data: ProbeResult }).data;

        // Did this single change flip the verdict? Derived by comparing two
        // real responses -- never predicted from the policy.
        const wasAllowed = previous.current.allowed;
        const personaChanged =
          previous.current.persona !== null &&
          previous.current.persona !== nextPersona;
        const purposeChanged =
          previous.current.persona !== null &&
          previous.current.purpose !== nextPurpose;

        const onlyOneChanged = personaChanged !== purposeChanged;
        const verdictFlipped =
          wasAllowed !== null && wasAllowed !== data.http.allowed;

        setChanged(
          onlyOneChanged ? (personaChanged ? "persona" : "purpose") : null,
        );
        setFlipped(onlyOneChanged && verdictFlipped);
        setResult(data);

        previous.current = {
          persona: nextPersona,
          purpose: nextPurpose,
          allowed: data.http.allowed,
        };
      } catch {
        setProbeError("Could not reach the API.");
        setResult(null);
      } finally {
        setPending(false);
      }
    },
    [],
  );

  // Load the real catalog -- personas, purposes and the seeded patient -- then
  // fire the opening probe. Nothing about them is hardcoded in the client.
  useEffect(() => {
    let cancelled = false;

    void (async () => {
      try {
        const response = await fetch("/api/demo/access-probe", {
          cache: "no-store",
        });
        const payload: unknown = await response.json();

        if (cancelled) return;

        if (!response.ok) {
          setCatalogError(
            (payload as { error?: { message?: string } }).error?.message ??
              "Could not load the explorer",
          );
          return;
        }

        const data = (payload as { data: ProbeCatalog }).data;
        const first = data.personas[0]?.id ?? null;

        setCatalog(data);
        setPersona(first);

        if (first) await probe(first, "TREATMENT");
      } catch {
        if (!cancelled) {
          setCatalogError(
            "Could not reach the API. Is the dev server running and the database seeded?",
          );
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [probe]);

  // Probing is driven by the interactions themselves rather than an effect,
  // so each request is traceable to the click that caused it.
  const selectPersona = useCallback(
    (next: string) => {
      setPersona(next);
      void probe(next, purpose);
    },
    [probe, purpose],
  );

  const selectPurpose = useCallback(
    (next: PurposeChoice) => {
      setPurpose(next);
      void probe(persona!, next);
    },
    [probe, persona],
  );

  if (catalogError) {
    return (
      <div className="space-y-8">
        <PageTitle title="Access Control Explorer" />
        <Card className="border-deny-500/30 bg-deny-500/[0.06] p-6">
          <p className="text-sm text-deny-300">{catalogError}</p>
          <p className="mt-3 text-sm text-ink-400">
            Start Postgres with <Mono>npm run db:up</Mono>, seed it with{" "}
            <Mono>npm run db:seed</Mono>, then reload.
          </p>
        </Card>
      </div>
    );
  }

  if (!catalog || !persona) {
    return (
      <div className="space-y-8">
        <PageTitle title="Access Control Explorer" />
        <div className="flex items-center gap-3 text-sm text-ink-500">
          <Spinner />
          Loading personas from the API…
        </div>
      </div>
    );
  }

  const activePersona = catalog.personas.find((p) => p.id === persona);

  return (
    <motion.div
      variants={stagger()}
      initial="hidden"
      animate="visible"
      className="space-y-10"
    >
      <motion.div variants={fadeUp}>
        <PageTitle
          title="Access Control Explorer"
          lede={
            <>
              A role is a ceiling, not a decision. Change{" "}
              <span className="text-ink-200">exactly one</span> input below and
              watch the verdict flip — every result is a live HTTP call to the
              real guarded endpoint.
            </>
          }
        />
      </motion.div>

      {/* ---- Inputs ---- */}
      <motion.div variants={fadeUp} className="grid gap-6 lg:grid-cols-[1.1fr_1fr]">
        <Card className="p-5">
          <div className="flex items-center justify-between">
            <SectionLabel>Caller</SectionLabel>
            <Highlight active={changed === "persona"} />
          </div>

          <div className="mt-4 space-y-2">
            {catalog.personas.map((option) => (
              <PersonaOption
                key={option.id}
                selected={option.id === persona}
                label={option.label}
                caption={option.caption}
                role={option.role}
                relationship={option.relationship}
                onSelect={() => selectPersona(option.id)}
              />
            ))}
          </div>
        </Card>

        <Card className="p-5">
          <div className="flex items-center justify-between">
            <SectionLabel>Purpose of use</SectionLabel>
            <Highlight active={changed === "purpose"} />
          </div>

          <div className="mt-4 grid gap-2">
            {catalog.purposes.map((option) => (
              <ChoiceRow
                key={option}
                selected={purpose === option}
                onSelect={() => selectPurpose(option)}
                title={option}
                caption={PURPOSE_CAPTIONS[option]}
              />
            ))}
            <ChoiceRow
              selected={purpose === null}
              onSelect={() => selectPurpose(null)}
              title="(header omitted)"
              caption="Send no X-Purpose-Of-Use header at all"
            />
          </div>

          <Divider className="my-4" />
          <p className="text-xs leading-relaxed text-ink-500">
            Sent as the{" "}
            <Mono className="text-[11.5px]">X-Purpose-Of-Use</Mono> header on the
            real request.
          </p>
        </Card>
      </motion.div>

      {/* ---- Verdict ---- */}
      <motion.div variants={fadeUp}>
        <Verdict
          result={result}
          pending={pending}
          error={probeError}
          flipped={flipped}
          changed={changed}
          patientLabel={`${catalog.patient.givenName} ${catalog.patient.familyName} · ${catalog.patient.mrn}`}
          expectation={activePersona?.expectation ?? ""}
        />
      </motion.div>

      {/* ---- Honesty note ---- */}
      <motion.div variants={fadeUp}>
        <Card muted className="p-5">
          <SectionLabel>How this page gets its sessions</SectionLabel>
          <p className="mt-3 max-w-3xl text-[13.5px] leading-relaxed text-ink-400">
            A browser holds one session cookie, so to act as three callers the
            server mints a real signed session token per persona and issues a
            real HTTP request to{" "}
            <Mono className="text-[11.5px]">/api/patients/:id</Mono>.{" "}
            <span className="text-ink-200">
              The authorization decision is entirely real
            </span>{" "}
            — <Mono className="text-[11.5px]">guard()</Mono> verifies the cookie,
            reloads the principal from Postgres, resolves the care relationship
            from Postgres and runs the ABAC evaluator.
          </p>
          <p className="mt-3 max-w-3xl text-[13.5px] leading-relaxed text-ink-400">
            What this page skips is the password and TOTP check — authentication
            is a separate concern, demonstrated for real on the sign-in page. The
            probe endpoint is disabled outside development and will only mint
            tokens for the three seeded demo accounts.
          </p>
        </Card>
      </motion.div>
    </motion.div>
  );
}

const PURPOSE_CAPTIONS: Record<PurposeOption, string> = {
  TREATMENT: "Direct clinical care of this patient",
  RESEARCH: "Secondary use — study or analysis",
  PATIENT_ACCESS: "The patient viewing their own record",
};

function Highlight({ active }: { active: boolean }) {
  return (
    <AnimatePresence>
      {active ? (
        <motion.span
          initial={{ opacity: 0, scale: 0.9 }}
          animate={{ opacity: 1, scale: 1 }}
          exit={{ opacity: 0, scale: 0.9 }}
          transition={EASE_OUT}
        >
          <Badge tone="live">changed</Badge>
        </motion.span>
      ) : null}
    </AnimatePresence>
  );
}

function PersonaOption({
  selected,
  label,
  caption,
  role,
  relationship,
  onSelect,
}: {
  selected: boolean;
  label: string;
  caption: string;
  role: string;
  relationship: { type: string; active: boolean };
  onSelect: () => void;
}) {
  const hasRelationship = relationship.type !== "NONE";

  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "relative w-full rounded-lg border p-3.5 text-left transition-colors",
        selected
          ? "border-accent-500/50 bg-accent-500/[0.07]"
          : "border-ground-700 bg-ground-900/40 hover:border-ground-600 hover:bg-ground-800/50",
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[14.5px] font-medium text-ink-50">{label}</div>
          <div className="mt-0.5 text-[12.5px] text-ink-500">{caption}</div>
        </div>
        {selected ? (
          <motion.span
            layoutId="persona-marker"
            transition={SPRING}
            className="mt-1 h-2 w-2 shrink-0 rounded-full bg-accent-400"
          />
        ) : null}
      </div>

      <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
        <Badge tone="neutral" className="normal-case tracking-normal">
          {role}
        </Badge>
        <Badge
          tone={hasRelationship ? "allow" : "neutral"}
          className="normal-case tracking-normal"
        >
          {hasRelationship
            ? `${relationship.type}${relationship.active ? "" : " (ended)"}`
            : "no relationship"}
        </Badge>
      </div>
    </button>
  );
}

function ChoiceRow({
  selected,
  onSelect,
  title,
  caption,
}: {
  selected: boolean;
  onSelect: () => void;
  title: string;
  caption: string;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "flex w-full items-center gap-3 rounded-lg border px-3.5 py-3 text-left transition-colors",
        selected
          ? "border-accent-500/50 bg-accent-500/[0.07]"
          : "border-ground-700 bg-ground-900/40 hover:border-ground-600 hover:bg-ground-800/50",
      )}
    >
      <span
        className={cn(
          "h-3.5 w-3.5 shrink-0 rounded-full border-2 transition-colors",
          selected ? "border-accent-400 bg-accent-400/25" : "border-ground-600",
        )}
      />
      <span className="min-w-0">
        <span className="block font-mono text-[12.5px] text-ink-100">
          {title}
        </span>
        <span className="mt-0.5 block text-[12.5px] text-ink-500">{caption}</span>
      </span>
    </button>
  );
}

function Verdict({
  result,
  pending,
  error,
  flipped,
  changed,
  patientLabel,
  expectation,
}: {
  result: ProbeResult | null;
  pending: boolean;
  error: string | null;
  flipped: boolean;
  changed: ChangedField;
  patientLabel: string;
  expectation: string;
}) {
  if (error) {
    return (
      <Card className="border-deny-500/30 bg-deny-500/[0.06] p-6">
        <p className="text-sm text-deny-300">{error}</p>
      </Card>
    );
  }

  const allowed = result?.http.allowed ?? false;

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-ground-700/70 px-5 py-3">
        <SectionLabel>Live response</SectionLabel>
        <div className="flex items-center gap-2">
          <span className="font-mono text-[11.5px] text-ink-600">
            GET /api/patients/{result?.input.patientId.slice(0, 8) ?? "…"}…
          </span>
          {result ? (
            <span className="font-mono text-[11.5px] text-ink-600">
              {result.http.durationMs}ms
            </span>
          ) : null}
        </div>
      </div>

      <div className="grid gap-0 lg:grid-cols-[300px_1fr]">
        {/* Verdict tile */}
        <div
          className={cn(
            "relative flex flex-col items-center justify-center gap-3 border-b p-8 lg:border-b-0 lg:border-r",
            "border-ground-700/70 transition-colors duration-300",
            result
              ? allowed
                ? "bg-allow-500/[0.06]"
                : "bg-deny-500/[0.06]"
              : "bg-ground-900/30",
          )}
        >
          <AnimatePresence mode="wait" initial={false}>
            {pending && !result ? (
              <motion.div
                key="pending"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="flex items-center gap-2 text-sm text-ink-500"
              >
                <Spinner />
                calling API…
              </motion.div>
            ) : result ? (
              <motion.div
                key={`${result.input.persona}-${String(result.input.purpose)}`}
                initial={{ opacity: 0, scale: 0.94, y: 6 }}
                animate={{ opacity: 1, scale: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.98, y: -4 }}
                transition={SPRING}
                className="flex flex-col items-center gap-2"
              >
                <div
                  className={cn(
                    "font-mono text-5xl font-semibold tracking-display",
                    allowed ? "text-allow-400" : "text-deny-400",
                  )}
                >
                  {allowed ? "ALLOW" : "DENY"}
                </div>
                <div className="font-mono text-[13px] text-ink-500">
                  HTTP {result.http.status}
                </div>
              </motion.div>
            ) : null}
          </AnimatePresence>

          {pending && result ? (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="absolute right-3 top-3"
            >
              <Spinner className="text-ink-600" />
            </motion.div>
          ) : null}
        </div>

        {/* Detail */}
        <div className="space-y-5 p-5">
          <AnimatePresence>
            {flipped ? (
              <motion.div
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={{ opacity: 0, height: 0 }}
                transition={EASE_OUT}
                className="overflow-hidden"
              >
                <div className="rounded-lg border border-accent-500/30 bg-accent-500/[0.07] px-4 py-3">
                  <p className="text-[13.5px] text-accent-300">
                    You changed one field —{" "}
                    <span className="font-semibold">
                      {changed === "persona" ? "the caller" : "the purpose"}
                    </span>{" "}
                    — and the verdict flipped.
                  </p>
                </div>
              </motion.div>
            ) : null}
          </AnimatePresence>

          {result ? (
            <>
              <div>
                <SectionLabel>Policy that decided</SectionLabel>
                <AnimatePresence mode="wait" initial={false}>
                  <motion.div
                    key={result.decision.policy + result.decision.reason}
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -4 }}
                    transition={EASE_OUT}
                    className="mt-2.5"
                  >
                    <Mono
                      className={cn(
                        "text-[13px]",
                        allowed ? "text-allow-300" : "text-deny-300",
                      )}
                    >
                      {result.decision.policy}
                    </Mono>
                    <p className="mt-2.5 text-[14px] leading-relaxed text-ink-200">
                      {result.decision.reason}
                    </p>
                  </motion.div>
                </AnimatePresence>
              </div>

              <Divider />

              <div>
                <SectionLabel>Input vector</SectionLabel>
                <dl className="mt-3 grid gap-x-6 gap-y-2 text-[13px] sm:grid-cols-2">
                  <Row
                    label="subject"
                    value={result.input.email}
                    highlight={changed === "persona"}
                  />
                  <Row label="role" value={result.input.role} highlight={changed === "persona"} />
                  <Row
                    label="relationship"
                    value={
                      result.input.relationship.type === "NONE"
                        ? "none"
                        : `${result.input.relationship.type}${
                            result.input.relationship.active ? " (active)" : " (ended)"
                          }`
                    }
                    highlight={changed === "persona"}
                  />
                  <Row
                    label="purpose"
                    value={result.input.purpose ?? "(no header)"}
                    highlight={changed === "purpose"}
                  />
                  <Row label="action" value="read" />
                  <Row label="resource" value={`PatientProfile · ${patientLabel}`} />
                </dl>
              </div>

              {expectation ? (
                <p className="text-[12.5px] italic text-ink-600">{expectation}</p>
              ) : null}

              <Divider />

              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={result.corroborated ? "live" : "deny"}>
                  {result.corroborated
                    ? "HTTP verdict matches policy engine"
                    : "MISMATCH — investigate"}
                </Badge>
                {!allowed ? (
                  <span className="text-[12px] text-ink-600">
                    The 403 body withholds the reason by design; it is surfaced
                    here from the policy engine server-side.
                  </span>
                ) : null}
              </div>
            </>
          ) : null}
        </div>
      </div>
    </Card>
  );
}

function Row({
  label,
  value,
  highlight = false,
}: {
  label: string;
  value: string;
  highlight?: boolean;
}) {
  return (
    <div className="flex items-baseline gap-2">
      <dt className="w-24 shrink-0 font-mono text-[11.5px] text-ink-600">
        {label}
      </dt>
      <motion.dd
        animate={
          highlight
            ? {
                backgroundColor: [
                  "rgba(56,189,248,0)",
                  "rgba(56,189,248,0.18)",
                  "rgba(56,189,248,0)",
                ],
              }
            : { backgroundColor: "rgba(56,189,248,0)" }
        }
        transition={{ duration: 1.1, ease: "easeOut" }}
        className="min-w-0 rounded px-1 py-0.5 text-ink-200"
      >
        {value}
      </motion.dd>
    </div>
  );
}
