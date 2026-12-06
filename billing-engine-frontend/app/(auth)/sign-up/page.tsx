import type { Metadata } from "next";

import { AuthShell } from "@/components/auth/auth-shell";
import { GoogleButton } from "@/components/auth/google-button";
import { SignUpForm } from "@/components/auth/sign-up-form";

export const metadata: Metadata = { title: "Create account" };

export default function SignUpPage() {
  return (
    <AuthShell
      title="Create account"
      subtitle="Get started with BillEngine in a minute."
    >
      <GoogleButton />

      <div className="my-6 flex items-center gap-4">
        <span className="h-px flex-1 bg-neutral-200" />
        <span className="text-sm text-neutral-500">or sign up with email</span>
        <span className="h-px flex-1 bg-neutral-200" />
      </div>

      <SignUpForm />
    </AuthShell>
  );
}