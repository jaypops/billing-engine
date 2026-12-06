"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  ArrowRight,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  Mail,
  User,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import { signUpSchema, type SignUpValues } from "@/lib/validations/auth";

const API_URL = process.env.NEXT_PUBLIC_API_URL;

const inputClass =
  "h-12 rounded-xl border-neutral-200 bg-white pl-11 text-[15px] shadow-xs placeholder:text-neutral-400";
const labelClass = "text-[15px] font-semibold text-neutral-900";
const iconClass =
  "pointer-events-none absolute left-4 top-1/2 size-5 -translate-y-1/2 text-neutral-800";

export function SignUpForm() {
  const router = useRouter();
  const [showPassword, setShowPassword] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    setError,
    formState: { errors, isSubmitting, isValid },
  } = useForm<SignUpValues>({
    resolver: zodResolver(signUpSchema),
    mode: "onTouched",
    defaultValues: { name: "", email: "", password: "" },
  });

  async function onSubmit(values: SignUpValues) {
    setServerError(null);
    try {
      // TODO: align the path and body with your Axum register endpoint.
      const res = await fetch(`${API_URL}/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify(values),
      });

      if (res.ok) {
        // Account is created unverified and an OTP is emailed; /verify takes it from here.
        router.push(`/verify?email=${encodeURIComponent(values.email)}`);
        return;
      }
      if (res.status === 409) {
        setError("email", {
          message: "An account with this email already exists.",
        });
        return;
      }
      setServerError(
        res.status === 429
          ? "Too many attempts. Please try again later."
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
      {/* Full name */}
      <div className="space-y-2">
        <Label htmlFor="name" className={labelClass}>
          Full Name
        </Label>
        <div className="relative">
          <User className={iconClass} />
          <Input
            id="name"
            type="text"
            autoComplete="name"
            placeholder="Your full name"
            aria-invalid={!!errors.name}
            aria-describedby="name-error"
            className={inputClass}
            {...register("name")}
          />
        </div>
        <p id="name-error" className="min-h-5 text-[13px] text-red-600">
          {errors.name?.message}
        </p>
      </div>

      {/* Email */}
      <div className="space-y-2">
        <Label htmlFor="email" className={labelClass}>
          Email Address
        </Label>
        <div className="relative">
          <Mail className={iconClass} />
          <Input
            id="email"
            type="email"
            autoComplete="email"
            placeholder="you@company.com"
            aria-invalid={!!errors.email}
            aria-describedby="email-error"
            className={inputClass}
            {...register("email")}
          />
        </div>
        <p id="email-error" className="min-h-5 text-[13px] text-red-600">
          {errors.email?.message}
        </p>
      </div>

      {/* Password */}
      <div className="space-y-2">
        <Label htmlFor="password" className={labelClass}>
          Password
        </Label>
        <div className="relative">
          <Lock className={iconClass} />
          <Input
            id="password"
            type={showPassword ? "text" : "password"}
            autoComplete="new-password"
            placeholder="Create a password"
            aria-invalid={!!errors.password}
            aria-describedby="password-hint"
            className={`${inputClass} pr-12`}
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
        {/* Doubles as the requirement hint, so the slot is never empty */}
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

      <p role="alert" className="min-h-5 text-sm text-red-600">
        {serverError}
      </p>

      <div className="flex items-center justify-between gap-4">
        <p className="text-sm text-neutral-500">
          Have an account?{" "}
          <Link
            href="/sign-in"
            className="font-semibold text-neutral-950 hover:underline"
          >
            Sign in
          </Link>
        </p>

        <Button
          type="submit"
          disabled={!isValid || isSubmitting}
          className="h-12 min-w-40 rounded-xl bg-black px-8 text-base font-semibold text-white hover:bg-neutral-800 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {isSubmitting ? (
            <Loader2 className="size-5 animate-spin" />
          ) : (
            <>
              Continue <ArrowRight className="size-5" />
            </>
          )}
        </Button>
      </div>

      <p className="pt-4 text-xs leading-relaxed text-neutral-500">
        By creating an account, you agree to our{" "}
        <Link href="/terms" className="underline hover:text-neutral-900">
          Terms
        </Link>{" "}
        and{" "}
        <Link href="/privacy" className="underline hover:text-neutral-900">
          Privacy Policy
        </Link>
        .
      </p>
    </form>
  );
}
