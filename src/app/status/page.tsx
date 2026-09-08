import type { Metadata } from "next";

import { StatusBoard } from "./status-board";

export const metadata: Metadata = {
  title: "System status — MedRec",
  description: "What is live and verifiable, and what is not built yet.",
};

export default function StatusPage() {
  return <StatusBoard />;
}
