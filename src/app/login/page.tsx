import type { Metadata } from "next";

import { LoginFlow } from "./login-flow";

export const metadata: Metadata = {
  title: "Sign in — MedRec",
  description: "Password plus TOTP, verified against the real API.",
};

export default function LoginPage() {
  return (
    <div className="py-4">
      <LoginFlow />
    </div>
  );
}
