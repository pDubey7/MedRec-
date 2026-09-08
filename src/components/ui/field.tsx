"use client";

import type { InputHTMLAttributes, Ref } from "react";

import { cn } from "@/lib/ui/cn";

export function Field({
  label,
  hint,
  className,
  ref,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & {
  label: string;
  hint?: string;
  /** React 19 passes refs to function components as an ordinary prop. */
  ref?: Ref<HTMLInputElement>;
}) {
  return (
    <label className="block">
      <span className="mb-2 block text-[13px] font-medium text-ink-200">
        {label}
      </span>
      <input
        ref={ref}
        className={cn(
          "w-full rounded-lg border border-ground-600 bg-ground-900/80 px-3.5 py-2.5",
          "text-[15px] text-ink-50 placeholder:text-ink-600",
          "transition-colors hover:border-ground-600 focus:border-accent-500 focus:outline-none",
          "focus:ring-4 focus:ring-accent-500/15",
          className,
        )}
        {...props}
      />
      {hint ? <span className="mt-2 block text-xs text-ink-500">{hint}</span> : null}
    </label>
  );
}
