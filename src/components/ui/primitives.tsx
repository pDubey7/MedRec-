import type { ReactNode } from "react";

import { cn } from "@/lib/ui/cn";

/**
 * The shared visual language: surfaces, type, labels, states.
 *
 * Server components — no interactivity, so they carry no client bundle cost.
 */

export function Card({
  children,
  className,
  muted = false,
}: {
  children: ReactNode;
  className?: string;
  /** Dims the surface, for content representing unbuilt work. */
  muted?: boolean;
}) {
  return (
    <div
      className={cn(
        "rounded-xl border backdrop-blur-sm",
        muted
          ? "border-ground-700/50 bg-ground-900/40"
          : "border-ground-700 bg-ground-850/80",
        className,
      )}
    >
      {children}
    </div>
  );
}

export function SectionLabel({ children }: { children: ReactNode }) {
  return (
    <h2 className="text-[11px] font-semibold uppercase tracking-[0.16em] text-ink-500">
      {children}
    </h2>
  );
}

export function PageTitle({
  title,
  lede,
}: {
  title: string;
  lede?: ReactNode;
}) {
  return (
    <header className="max-w-2xl">
      <h1 className="text-[2rem] font-semibold leading-tight tracking-display text-ink-50 sm:text-4xl">
        {title}
      </h1>
      {lede ? (
        <p className="mt-3 text-[15px] leading-relaxed text-ink-400">{lede}</p>
      ) : null}
    </header>
  );
}

type Tone = "neutral" | "live" | "allow" | "deny" | "planned";

const TONE_CLASSES: Record<Tone, string> = {
  neutral: "border-ground-600 bg-ground-800 text-ink-400",
  live: "border-accent-500/30 bg-accent-500/10 text-accent-300",
  allow: "border-allow-500/30 bg-allow-500/10 text-allow-300",
  deny: "border-deny-500/30 bg-deny-500/10 text-deny-300",
  planned: "border-planned-400/25 bg-planned-400/[0.07] text-planned-300",
};

export function Badge({
  children,
  tone = "neutral",
  className,
}: {
  children: ReactNode;
  tone?: Tone;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1",
        "text-[11px] font-medium uppercase tracking-[0.08em]",
        TONE_CLASSES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

/** A small status dot; `pulse` marks something verified live this session. */
export function Dot({ tone = "neutral", pulse = false }: { tone?: Tone; pulse?: boolean }) {
  const fill: Record<Tone, string> = {
    neutral: "bg-ink-500",
    live: "bg-accent-400",
    allow: "bg-allow-400",
    deny: "bg-deny-400",
    planned: "bg-planned-400",
  };

  return (
    <span className="relative inline-flex h-2 w-2 shrink-0">
      {pulse ? (
        <span
          className={cn(
            "absolute inline-flex h-full w-full animate-ping rounded-full opacity-60",
            fill[tone],
          )}
        />
      ) : null}
      <span className={cn("relative inline-flex h-2 w-2 rounded-full", fill[tone])} />
    </span>
  );
}

/** Monospace inline code, for identifiers and policy names. */
export function Mono({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <code
      className={cn(
        "rounded bg-ground-800 px-1.5 py-0.5 font-mono text-[12.5px] text-ink-200",
        className,
      )}
    >
      {children}
    </code>
  );
}

export function Divider({ className }: { className?: string }) {
  return <div className={cn("h-px w-full bg-ground-700/70", className)} />;
}
