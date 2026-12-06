import type { Metadata } from "next";
import { redirect } from "next/navigation";

import { AuthShell } from "@/components/auth/auth-shell";
import { ResetPasswordForm } from "@/components/auth/reset-password-form";

export const metadata: Metadata = { title: "Reset password" };

export default async function ResetPasswordPage({
  searchParams,
}: {
  searchParams: Promise<{ email?: string }>;
}) {
  const { email } = await searchParams;

  // Without an email there's nothing to reset; start over.
  if (!email) redirect("/forgot-password");

  return (
    <AuthShell
      title="Reset password"
      subtitle={`We sent a 6-digit code to ${email}. Enter it below with your new password.`}
    >
      <ResetPasswordForm email={email} />
    </AuthShell>
  );
}