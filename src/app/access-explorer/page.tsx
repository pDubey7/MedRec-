import type { Metadata } from "next";

import { AccessExplorer } from "./explorer";

export const metadata: Metadata = {
  title: "Access Control Explorer — MedRec",
  description:
    "Change one variable and watch the live authorization decision flip.",
};

export default function AccessExplorerPage() {
  return <AccessExplorer />;
}
