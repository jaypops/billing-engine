"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { ArrowLeft, ArrowRight, Loader2, Mail } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  forgotPasswordSchema,
  type ForgotPasswordValues,
} from "@/lib/validations/auth";

const API_URL = process.env.NEXT_PUBLIC_API_URL;

export function ForgotPasswordForm() {
  const router = useRouter();
  const [serverError, setServerError] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting, isValid },
  } = useForm<ForgotPasswordValues>({
    resolver: zodResolver(forgotPasswordSchema),
    mode: "onTouched",
    defaultValues: { email: "" },
  });

  async function onSubmit(values: ForgotPasswordValues) {
    setServerError(null);
    try {
      // TODO: align the path and body with your Axum endpoint.
      const res = await fetch(`${API_URL}/auth/forgot-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(values),
      });

      if (res.ok) {
        // The backend should answer 200 whether or not the email has an account,
        // so this page never reveals which emails are registered.
        router.push(`/reset-password?email=${encodeURIComponent(values.email)}`);
        return;
      }
      setServerError(
        res.status === 429
          ? "Too many requests. Please wait a few minutes and try again."
          : "Something went wrong. Please try again.",
      );
    } catch {
      setServerError(
        "Can't reach the server. Check your connection and try again.",
      );
    }
  }

  return (
    <form onSubmit={handleSubmit(onSubmit)} noValidate className="space-y-2">
      <div className="space-y-2">
        <Label
          htmlFor="email"
          className="text-[15px] font-semibold text-neutral-900"
        >
          Email Address
        </Label>
        <div className="relative">
          <Mail className="pointer-events-none absolute left-4 top-1/2 size-5 -translate-y-1/2 text-neutral-800" />
          <Input
            id="email"
            type="email"
            autoComplete="email"
            placeholder="you@company.com"
            aria-invalid={!!errors.email}
            aria-describedby="email-error"
            className="h-12 rounded-xl border-neutral-200 bg-white pl-11 text-[15px] shadow-xs placeholder:text-neutral-400"
            {...register("email")}
          />
        </div>
        <p id="email-error" className="min-h-5 text-[13px] text-red-600">
          {errors.email?.message}
        </p>
      </div>

      <p role="alert" className="min-h-5 text-sm text-red-600">
        {serverError}
      </p>

      <div className="flex items-center justify-between gap-4">
        <Link
          href="/sign-in"
          className="inline-flex items-center gap-1.5 text-sm font-semibold text-neutral-950 hover:underline"
        >
          <ArrowLeft className="size-4" />
          Back to sign in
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
              Send code <ArrowRight className="size-5" />
            </>
          )}
        </Button>
      </div>
    </form>
  );
}   