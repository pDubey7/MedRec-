"use client";

import { motion } from "framer-motion";
import Link from "next/link";

import { Badge } from "@/components/ui/primitives";
import { EASE_OUT, fadeUp, stagger } from "@/lib/ui/motion";

export function Hero() {
  return (
    <motion.section
      variants={stagger()}
      initial="hidden"
      animate="visible"
      className="relative pt-6"
    >
      {/* A single soft accent wash, well behind the content. */}
      <motion.div
        aria-hidden
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ ...EASE_OUT, duration: 0.9 }}
        className="pointer-events-none absolute -top-24 left-1/4 -z-10 h-72 w-72 rounded-full bg-accent-500/10 blur-[100px]"
      />

      <motion.div variants={fadeUp}>
        <Badge tone="live">demo build</Badge>
      </motion.div>

      <motion.h1
        variants={fadeUp}
        className="mt-5 max-w-3xl text-4xl font-semibold leading-[1.08] tracking-display text-ink-50 sm:text-[3.25rem]"
      >
        Access control you can{" "}
        <span className="text-accent-400">watch decide</span>.
      </motion.h1>

      <motion.p
        variants={fadeUp}
        className="mt-5 max-w-2xl text-[16px] leading-relaxed text-ink-400"
      >
        A privacy-preserving medical record platform. Authentication, MFA, a
        KMS-backed crypto boundary and a real ABAC policy engine are built and
        tested. Record storage and tamper-evidence are not — and this UI says so.
      </motion.p>

      <motion.div variants={fadeUp} className="mt-8 flex flex-wrap gap-3">
        <Link
          href="/access-explorer"
          className="rounded-lg bg-accent-500 px-5 py-2.5 text-sm font-semibold text-ground-950 transition-colors hover:bg-accent-400"
        >
          Try the Access Explorer
        </Link>
        <Link
          href="/status"
          className="rounded-lg border border-ground-600 bg-ground-800/60 px-5 py-2.5 text-sm text-ink-200 transition-colors hover:bg-ground-700/60"
        >
          See what&apos;s built
        </Link>
      </motion.div>
    </motion.section>
  );
}
