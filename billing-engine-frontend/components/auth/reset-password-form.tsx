"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  ArrowLeft,
  ArrowRight,
  Eye,
  EyeOff,
  Loader2,
  Lock,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  InputOTP,
  InputOTPGroup,
  InputOTPSlot,
} from "@/components/ui/input-otp";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import {
  resetPasswordSchema,
  type ResetPasswordValues,
} from "@/lib/validations/auth";

const API_URL = process.env.NEXT_PUBLIC_API_URL;
const RESEND_SECONDS = 60;

const slotClass =
  "size-12 rounded-xl border border-neutral-200 text-lg font-semibold first:rounded-xl first:border last:rounded-xl";

export function ResetPasswordForm({ email }: { email: string }) {
  const router = useRouter();
  const [showPassword, setShowPassword] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);
  const [cooldown, setCooldown] = useState(RESEND_SECONDS);
  const [resending, setResending] = useState(false);
  const [resendNote, setResendNote] = useState<string | null>(null);

  const {
    register,
    control,
    handleSubmit,
    formState: { errors, isSubmitting, isValid },
  } = useForm<ResetPasswordValues>({
    resolver: zodResolver(resetPasswordSchema),
    mode: "onTouched",
    defaultValues: { code: "", password: "" },
  });

  // Resend cooldown: counts down once per second until it hits 0.
  useEffect(() => {
    if (cooldown <= 0) return;
    const id = setTimeout(() => setCooldown((s) => s - 1), 1000);
    return () => clearTimeout(id);
  }, [cooldown]);

  async function onSubmit(values: ResetPasswordValues) {
    setServerError(null);
    try {
      // TODO: align the path and body with your Axum endpoint.
      const res = await fetch(`${API_URL}/auth/reset-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, ...values }),
      });

      if (res.ok) {
        router.push("/sign-in?reset=success");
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
      const res = await fetch(`${API_URL}/auth/forgot-password`, {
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
      {/* Code */}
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

      {/* New password */}
      <div className="space-y-2">
        <Label
          htmlFor="password"
          className="text-[15px] font-semibold text-neutral-900"
        >
          New Password
        </Label>
        <div className="relative">
          <Lock className="pointer-events-none absolute left-4 top-1/2 size-5 -translate-y-1/2 text-neutral-800" />
          <Input
            id="password"
            type={showPassword ? "text" : "password"}
            autoComplete="new-password"
            placeholder="Create a new password"
            aria-invalid={!!errors.password}
            aria-describedby="password-hint"
            className="h-12 rounded-xl border-neutral-200 bg-white pl-11 pr-12 text-[15px] shadow-xs placeholder:text-neutral-400"
            {...register("password")}
          />
          <button
            type="button"
            onClick={() => setShowPassword((v) => !v)}
            aria-label={showPassword ? "Hide password" : "Show password"}
            className="absolute right-4 top-1/2 -translate-y-1/2 text-neutral-700 hover:text-neutral-900"
          >
            {showPassword ? (
              <Eye className="size-5" />
            ) : (
              <EyeOff className="size-5" />
            )}
          </button>
        </div>
        <p
          id="password-hint"
          className={cn(
            "min-h-5 text-[13px]",
            errors.password ? "text-red-600" : "text-neutral-500",
          )}
        >
          {errors.password?.message ?? "Use at least 8 characters."}
        </p>
      </div>

      {/* Resend + messages share one fixed-height area so nothing jumps */}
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
          href="/forgot-password"
          className="inline-flex items-center gap-1.5 text-sm font-semibold text-neutral-950 hover:underline"
        >
          <ArrowLeft className="size-4" />
          Change email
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
              Reset <ArrowRight className="size-5" />
            </>
          )}
        </Button>
      </div>
    </form>
  );
}