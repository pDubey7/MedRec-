"use client";

import { AnimatePresence, motion } from "framer-motion";
import Link from "next/link";
import { useEffect, useState } from "react";

import { Spinner } from "@/components/ui/button";
import {
  Badge,
  Card,
  Divider,
  Dot,
  Mono,
  PageTitle,
  SectionLabel,
} from "@/components/ui/primitives";
import { cn } from "@/lib/ui/cn";
import { EASE_OUT, fadeUp, stagger } from "@/lib/ui/motion";

import { PILLARS } from "./pillars";

/**
 * Honest project status.
 *
 * Two kinds of claim appear here, and they are never mixed:
 *   - "live" pillars, backed by code that exists and is tested;
 *   - "planned" pillars, dimmed and explicitly labelled as not built.
 *
 * The live reachability probe at the top is a real request; if the API or the
 * database is down it says so rather than showing a green light.
 */

type ProbeState =
  | { kind: "checking" }
  | { kind: "up"; personas: number; patient: string; latencyMs: number }
  | { kind: "down"; message: string };

export function StatusBoard() {
  const [probe, setProbe] = useState<ProbeState>({ kind: "checking" });

  useEffect(() => {
    let cancelled = false;

    void (async () => {
      const startedAt = performance.now();
      try {
        const response = await fetch("/api/demo/access-probe", {
          cache: "no-store",
        });
        const payload: unknown = await response.json();
        const latencyMs = Math.round(performance.now() - startedAt);

        if (cancelled) return;

        if (!response.ok) {
          setProbe({
            kind: "down",
            message:
              (payload as { error?: { message?: string } }).error?.message ??
              "The API responded with an error.",
          });
          return;
        }

        const data = (payload as {
          data: {
            personas: unknown[];
            patient: { givenName: string; familyName: string; mrn: string };
          };
        }).data;

        setProbe({
          kind: "up",
          personas: data.personas.length,
          patient: `${data.patient.givenName} ${data.patient.familyName} · ${data.patient.mrn}`,
          latencyMs,
        });
      } catch {
        if (!cancelled) {
          setProbe({
            kind: "down",
            message:
              "Could not reach the API. Is the dev server running and Postgres up?",
          });
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  const live = PILLARS.filter((p) => p.status === "live");
  const planned = PILLARS.filter((p) => p.status === "planned");

  return (
    <motion.div
      variants={stagger()}
      initial="hidden"
      animate="visible"
      className="space-y-12"
    >
      <motion.div variants={fadeUp}>
        <PageTitle
          title="System status"
          lede={
            <>
              What is built and verifiable today, and what is still ahead. The
              unbuilt half is listed deliberately — this page is meant to be a
              progress report, not a sales pitch.
            </>
          }
        />
      </motion.div>

      {/* ---- Live reachability ---- */}
      <motion.div variants={fadeUp}>
        <Card className="p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <Dot
                tone={
                  probe.kind === "up"
                    ? "allow"
                    : probe.kind === "down"
                      ? "deny"
                      : "neutral"
                }
                pulse={probe.kind === "up"}
              />
              <div>
                <div className="text-[14.5px] font-medium text-ink-50">
                  {probe.kind === "checking"
                    ? "Checking the backend…"
                    : probe.kind === "up"
                      ? "API and database reachable"
                      : "Backend unreachable"}
                </div>
                <AnimatePresence mode="wait" initial={false}>
                  <motion.div
                    key={probe.kind}
                    initial={{ opacity: 0, y: 4 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -4 }}
                    transition={EASE_OUT}
                    className="mt-0.5 text-[12.5px] text-ink-500"
                  >
                    {probe.kind === "up"
                      ? `${probe.personas} seeded principals · patient ${probe.patient} · ${probe.latencyMs}ms`
                      : probe.kind === "down"
                        ? probe.message
                        : " "}
                  </motion.div>
                </AnimatePresence>
              </div>
            </div>

            {probe.kind === "checking" ? <Spinner className="text-ink-600" /> : null}
          </div>
        </Card>
      </motion.div>

      {/* ---- Live pillars ---- */}
      <motion.section variants={fadeUp} className="space-y-4">
        <div className="flex items-baseline justify-between gap-4">
          <SectionLabel>Live and verifiable</SectionLabel>
          <span className="text-[12px] text-ink-600">
            {live.length} capabilities
          </span>
        </div>

        <motion.div
          variants={stagger(0.05)}
          className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
        >
          {live.map((pillar) => (
            <motion.div key={pillar.name} variants={fadeUp}>
              <PillarCard pillar={pillar} />
            </motion.div>
          ))}
        </motion.div>
      </motion.section>

      {/* ---- Planned pillars ---- */}
      <motion.section variants={fadeUp} className="space-y-4">
        <div className="flex items-baseline justify-between gap-4">
          <SectionLabel>Not built yet</SectionLabel>
          <span className="text-[12px] text-ink-600">
            {planned.length} planned
          </span>
        </div>

        <p className="max-w-2xl text-[13.5px] leading-relaxed text-ink-500">
          These are the platform&apos;s namesake features. None of them exist in
          code today. Some primitives they depend on are ready — the signing keys
          and canonical hashing are done — but nothing signs or chains a record.
        </p>

        <motion.div
          variants={stagger(0.03)}
          className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
        >
          {planned.map((pillar) => (
            <motion.div key={pillar.name} variants={fadeUp}>
              <PillarCard pillar={pillar} />
            </motion.div>
          ))}
        </motion.div>
      </motion.section>

      {/* ---- Try it ---- */}
      <motion.div variants={fadeUp}>
        <Card className="p-5">
          <SectionLabel>See it working</SectionLabel>
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <NextStep
              href="/access-explorer"
              title="Access Control Explorer"
              body="Flip one input and watch a live authorization decision change."
            />
            <NextStep
              href="/login"
              title="Sign in with MFA"
              body="Real argon2 login, real TOTP challenge, real replay rejection."
            />
          </div>
          <Divider className="my-5" />
          <p className="text-[12.5px] leading-relaxed text-ink-600">
            The crypto library is covered by 146 unit tests. Run{" "}
            <Mono className="text-[11.5px]">npm test</Mono> to see them — that
            claim is checkable, not decorative.
          </p>
        </Card>
      </motion.div>
    </motion.div>
  );
}

function PillarCard({ pillar }: { pillar: (typeof PILLARS)[number] }) {
  const planned = pillar.status === "planned";

  return (
    <Card
      muted={planned}
      className={cn(
        "h-full p-4 transition-colors",
        planned ? "opacity-65 hover:opacity-90" : "hover:border-ground-600",
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <h3
          className={cn(
            "text-[14px] font-medium leading-snug",
            planned ? "text-ink-400" : "text-ink-50",
          )}
        >
          {pillar.name}
        </h3>
        <Badge tone={planned ? "planned" : "live"}>
          {planned ? "planned" : "live"}
        </Badge>
      </div>

      <p
        className={cn(
          "mt-2.5 text-[12.5px] leading-relaxed",
          planned ? "text-ink-600" : "text-ink-400",
        )}
      >
        {pillar.summary}
      </p>

      <p className="mt-3 text-[11.5px] leading-relaxed text-ink-600">
        {planned ? "→ " : "✓ "}
        {pillar.evidence}
      </p>
    </Card>
  );
}

function NextStep({
  href,
  title,
  body,
}: {
  href: string;
  title: string;
  body: string;
}) {
  return (
    <Link
      href={href}
      className={cn(
        "group rounded-lg border border-ground-700 bg-ground-900/40 p-4",
        "transition-colors hover:border-accent-500/40 hover:bg-accent-500/[0.05]",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[14px] font-medium text-ink-50">{title}</span>
        <span className="text-ink-600 transition-transform group-hover:translate-x-0.5">
          →
        </span>
      </div>
      <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-500">{body}</p>
    </Link>
  );
}
