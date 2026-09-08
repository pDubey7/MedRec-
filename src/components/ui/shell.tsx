"use client";

import { motion } from "framer-motion";
import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";

import { cn } from "@/lib/ui/cn";
import { EASE_OUT } from "@/lib/ui/motion";

const NAV = [
  { href: "/status", label: "Status" },
  { href: "/access-explorer", label: "Access Explorer" },
  { href: "/login", label: "Sign in" },
];

export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname();

  return (
    <div className="bg-grid flex min-h-full flex-col">
      <header className="sticky top-0 z-40 border-b border-ground-800/80 bg-ground-950/70 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-6xl items-center gap-8 px-6">
          <Link href="/" className="group flex items-center gap-2.5">
            <Logo />
            <span className="text-[15px] font-semibold tracking-display text-ink-50">
              MedRec
            </span>
          </Link>

          <nav className="flex items-center gap-1">
            {NAV.map((item) => {
              const active =
                pathname === item.href || pathname.startsWith(`${item.href}/`);

              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={cn(
                    "relative rounded-lg px-3 py-2 text-[13.5px] transition-colors",
                    active ? "text-ink-50" : "text-ink-500 hover:text-ink-200",
                  )}
                >
                  {active ? (
                    // One shared layoutId slides the pill between tabs.
                    <motion.span
                      layoutId="nav-active"
                      className="absolute inset-0 rounded-lg bg-ground-800"
                      transition={EASE_OUT}
                    />
                  ) : null}
                  <span className="relative">{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl flex-1 px-6 py-12 sm:py-16">
        {children}
      </main>

      <footer className="border-t border-ground-800/80 px-6 py-6">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-600">
          <span>MedRec — demo build</span>
          <span aria-hidden>·</span>
          <span>
            Every result in this UI comes from a live API call. Nothing is mocked.
          </span>
        </div>
      </footer>
    </div>
  );
}

function Logo() {
  return (
    <svg
      viewBox="0 0 24 24"
      className="h-[22px] w-[22px] text-accent-400"
      fill="none"
      aria-hidden
    >
      <path
        d="M12 2.5 4 6v6.2c0 4.6 3.2 8.3 8 9.3 4.8-1 8-4.7 8-9.3V6l-8-3.5Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M12 8.6v6.8M8.6 12h6.8"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </svg>
  );
}
