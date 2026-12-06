"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { ArrowLeft, ArrowRight, Loader2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  InputOTP,
  InputOTPGroup,
  InputOTPSlot,
} from "@/components/ui/input-otp";
import { Label } from "@/components/ui/label";
import {
  verifyEmailSchema,
  type VerifyEmailValues,
} from "@/lib/validations/auth";

const API_URL = process.env.NEXT_PUBLIC_API_URL;
const RESEND_SECONDS = 60;

const slotClass =
  "size-12 rounded-xl border border-neutral-200 text-lg font-semibold first:rounded-xl first:border last:rounded-xl";

export function VerifyEmailForm({ email }: { email: string }) {
  const router = useRouter();
  const [serverError, setServerError] = useState<string | null>(null);
  // A code was just sent when the user landed here, so start on cooldown.
  const [cooldown, setCooldown] = useState(RESEND_SECONDS);
  const [resending, setResending] = useState(false);
  const [resendNote, setResendNote] = useState<string | null>(null);

  const {
    control,
    handleSubmit,
    formState: { errors, isSubmitting, isValid },
  } = useForm<VerifyEmailValues>({
    resolver: zodResolver(verifyEmailSchema),
    mode: "onTouched",
    defaultValues: { code: "" },
  });

  useEffect(() => {
    if (cooldown <= 0) return;
    const id = setTimeout(() => setCooldown((s) => s - 1), 1000);
    return () => clearTimeout(id);
  }, [cooldown]);

  async function onSubmit(values: VerifyEmailValues) {
    setServerError(null);
    try {
      // TODO: align the path and body with your Axum endpoint.
      const res = await fetch(`${API_URL}/auth/verify-email`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include", // the backend starts the session on success
        body: JSON.stringify({ email, ...values }),
      });

      if (res.ok) {
        router.push("/plans");
        router.refresh();
        return;
      }
      if (res.status === 400 || res.status === 401) {
        setServerError("That code is invalid or has expired.");
        return;
      }
      setServerError(
        res.status === 429
          ? "Too many attempts. Please request a new code later."
          : "Something went wrong. Please try again.",
      );
    } catch {
      setServerError(
        "Can't reach the server. Check your connection and try again.",
      );
    }
  }

  async function resend() {
    setResending(true);
    setResendNote(null);
    setServerError(null);
    try {
      // TODO: align with your Axum endpoint.
      const res = await fetch(`${API_URL}/auth/resend-verification`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      if (res.ok) {
        setResendNote("A new code is on its way.");
        setCooldown(RESEND_SECONDS);
      } else {
        setServerError(
          res.status === 429
            ? "Too many requests. Please wait a few minutes."
            : "Couldn't resend the code. Please try again.",
        );
      }
    } catch {
      setServerError("Can't reach the server. Please try again.");
    } finally {
      setResending(false);
    }
  }

  return (
    <form onSubmit={handleSubmit(onSubmit)} noValidate className="space-y-2">
      <div className="space-y-2">
        <Label className="text-[15px] font-semibold text-neutral-900">
          Verification Code
        </Label>
        <Controller
          control={control}
          name="code"
          render={({ field }) => (
            <InputOTP
              maxLength={6}
              inputMode="numeric"
              pattern="^[0-9]*$"
              autoComplete="one-time-code"
              autoFocus
              value={field.value}
              onChange={field.onChange}
              onBlur={field.onBlur}
              aria-invalid={!!errors.code}
            >
              <InputOTPGroup className="gap-2">
                {Array.from({ length: 6 }, (_, i) => (
                  <InputOTPSlot key={i} index={i} className={slotClass} />
                ))}
              </InputOTPGroup>
            </InputOTP>
          )}
        />
        <p className="min-h-5 text-[13px] text-red-600">
          {errors.code?.message}
        </p>
      </div>

      {/* Messages + resend share one fixed-height area so nothing jumps */}
      <div className="min-h-10 space-y-1">
        <p role="alert" className="min-h-5 text-sm text-red-600">
          {serverError}
        </p>
        <p className="text-sm text-neutral-500">
          {resendNote && !serverError ? `${resendNote} ` : null}
          Didn&apos;t get it?{" "}
          <button
            type="button"
            onClick={resend}
            disabled={cooldown > 0 || resending}
            className="font-semibold text-neutral-950 hover:underline disabled:cursor-not-allowed disabled:text-neutral-400 disabled:no-underline"
          >
            {cooldown > 0 ? `Resend code in ${cooldown}s` : "Resend code"}
          </button>
        </p>
      </div>

      <div className="flex items-center justify-between gap-4 pt-2">
        <Link
          href="/sign-up"
          className="inline-flex items-center gap-1.5 text-sm font-semibold text-neutral-950 hover:underline"
        >
          <ArrowLeft className="size-4" />
          Wrong email?
        </Link>

        <Button
          type="submit"
          disabled={!isValid || isSubmitting}
          className="h-12 min-w-40 rounded-xl bg-black px-8 text-base font-semibold text-white hover:bg-neutral-800 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {isSubmitting ? (
            <Loader2 className="size-5 animate-spin" />
          ) : (
            <>
              Verify <ArrowRight className="size-5" />
            </>
          )}
        </Button>
      </div>
    </form>
  );
}