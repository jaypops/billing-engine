import type { Metadata } from "next";

import { AuthShell } from "@/components/auth/auth-shell";
import { GoogleButton } from "@/components/auth/google-button";
import { SignInForm } from "@/components/auth/sign-in-form";

export const metadata: Metadata = { title: "Sign in" };

export default function SignInPage() {
  return (
    <AuthShell
      title="Sign in"
      subtitle="Welcome back! Please sign in to your account."
    >
      <GoogleButton />

      <div className="my-6 flex items-center gap-4">
        <span className="h-px flex-1 bg-neutral-200" />
        <span className="text-sm text-neutral-500">or sign in with email</span>
        <span className="h-px flex-1 bg-neutral-200" />
      </div>

      <SignInForm />
    </AuthShell>
  );
}