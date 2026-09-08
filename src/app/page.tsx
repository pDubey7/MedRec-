import Link from "next/link";

import { Badge, Card, Mono, SectionLabel } from "@/components/ui/primitives";

import { Hero } from "./hero";

const MATRIX = [
  { caller: "Doctor (their patient)", purpose: "TREATMENT", verdict: "ALLOW" },
  { caller: "Lab tech (no relationship)", purpose: "TREATMENT", verdict: "DENY" },
  { caller: "Doctor (their patient)", purpose: "RESEARCH", verdict: "DENY" },
  { caller: "The patient", purpose: "PATIENT_ACCESS", verdict: "ALLOW" },
  { caller: "The patient", purpose: "TREATMENT", verdict: "DENY" },
] as const;

export default function Home() {
  return (
    <div className="space-y-16">
      <Hero />

      <section className="grid gap-4 lg:grid-cols-[1.15fr_1fr]">
        <Card className="p-6">
          <SectionLabel>The idea</SectionLabel>
          <p className="mt-4 text-[15px] leading-relaxed text-ink-300">
            A role is a{" "}
            <span className="text-ink-50">ceiling, not a decision</span>. A doctor
            holds <Mono>read</Mono> on every patient profile in the system — and
            is still refused any chart they have no active care relationship
            with, and refused their own patient&apos;s chart under the wrong
            purpose.
          </p>
          <p className="mt-4 text-[15px] leading-relaxed text-ink-400">
            That closes the insider-browsing hole role-only systems leave open.
            The explorer lets you flip one variable at a time and watch it
            happen against the live API.
          </p>
          <Link
            href="/access-explorer"
            className="mt-6 inline-flex items-center gap-2 text-[14px] text-accent-400 transition-colors hover:text-accent-300"
          >
            Open the Access Explorer
            <span aria-hidden>→</span>
          </Link>
        </Card>

        <Card className="overflow-hidden">
          <div className="border-b border-ground-700/70 px-5 py-3">
            <SectionLabel>Verified decision matrix</SectionLabel>
          </div>
          <ul className="divide-y divide-ground-700/60">
            {MATRIX.map((row) => (
              <li
                key={`${row.caller}-${row.purpose}`}
                className="flex items-center gap-3 px-5 py-3"
              >
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px] text-ink-200">
                    {row.caller}
                  </div>
                  <div className="mt-0.5 font-mono text-[11.5px] text-ink-600">
                    {row.purpose}
                  </div>
                </div>
                <Badge tone={row.verdict === "ALLOW" ? "allow" : "deny"}>
                  {row.verdict}
                </Badge>
              </li>
            ))}
          </ul>
          <div className="border-t border-ground-700/70 px-5 py-3">
            <p className="text-[11.5px] leading-relaxed text-ink-600">
              Reproduce every row live in the explorer.
            </p>
          </div>
        </Card>
      </section>
    </div>
  );
}
