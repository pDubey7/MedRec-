import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Next 16 otherwise writes AGENTS.md/CLAUDE.md into the repo root on boot.
  agentRules: false,
};

export default nextConfig;
