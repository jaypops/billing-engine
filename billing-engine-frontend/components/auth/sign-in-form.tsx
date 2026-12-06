"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { ArrowRight, Eye, EyeOff, Loader2, Lock, Mail } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { signInSchema, type SignInValues } from "@/lib/validations/auth";

const API_URL = process.env.NEXT_PUBLIC_API_URL;

const inputClass =
  "h-12 rounded-xl border-neutral-200 bg-white pl-11 text-[15px] shadow-xs placeholder:text-neutral-400";

export function SignInForm() {
  const router = useRouter();
  const [showPassword, setShowPassword] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);

  const {
    register,
    control,
    handleSubmit,
    formState: { errors, isSubmitting, isValid },
  } = useForm<SignInValues>({
    resolver: zodResolver(signInSchema),
    mode: "onTouched",
    defaultValues: { email: "", password: "", remember: false },
  });

  async function onSubmit(values: SignInValues) {
    setServerError(null);
    try {
      const res = await fetch(`${API_URL}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include", // server-side session cookie
        body: JSON.stringify(values),
      });

      if (res.ok) {
        router.push("/plans");
        router.refresh();
        return;
      }
      // TODO: align with your backend. Assumes 403 = email not verified yet.
      if (res.status === 403) {
        router.push("/verify");
        return;
      }
      setServerError(
        res.status === 429
          ? "Too many attempts. Please try again later."
          : "Invalid email or password.",
      );
    } catch {
      setServerError(
        "Can't reach the server. Check your connection and try again.",
      );
    }
  }

  return (
    <form onSubmit={handleSubmit(onSubmit)} noValidate className="space-y-5">
      {serverError && (
        <p
          role="alert"
          className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700"
        >
          {serverError}
        </p>
      )}

      {/* Email */}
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
            aria-describedby={errors.email ? "email-error" : undefined}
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
        <Label
          htmlFor="password"
          className="text-[15px] font-semibold text-neutral-900"
        >
          Password
        </Label>
        <div className="relative">
          <Lock className="pointer-events-none absolute left-4 top-1/2 size-5 -translate-y-1/2 text-neutral-800" />
          <Input
            id="password"
            type={showPassword ? "text" : "password"}
            autoComplete="current-password"
            placeholder="Enter your password"
            aria-invalid={!!errors.password}
            aria-describedby={errors.password ? "password-error" : undefined}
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
        <p id="password-error" className="min-h-5 text-[13px] text-red-600">
          {errors.password?.message}
        </p>
      </div>

      {/* Remember me / forgot password */}
      <div className="flex items-center justify-between">
        <Controller
          control={control}
          name="remember"
          render={({ field }) => (
            <div className="flex items-center gap-3">
              <Checkbox
                id="remember"
                checked={field.value}
                onCheckedChange={(checked) => field.onChange(checked === true)}
                className="size-5 rounded-md border-neutral-800"
              />
              <Label
                htmlFor="remember"
                className="text-[15px] font-normal text-neutral-900"
              >
                Remember me
              </Label>
            </div>
          )}
        />
        <Link
          href="/forgot-password"
          className="text-[15px] text-neutral-900 hover:underline"
        >
          Forgot Password?
        </Link>
      </div>

      <div className="flex items-center justify-between gap-4">
        <p className="text-sm text-neutral-500">
          New here?{" "}
          <Link
            href="/sign-up"
            className="font-semibold text-neutral-950 hover:underline"
          >
            Create account
          </Link>
        </p>

        <Button
          type="submit"
          disabled={!isValid || isSubmitting}
          className="h-12 min-w-40 rounded-xl cursor-pointer bg-black px-8 text-base font-semibold text-white hover:bg-neutral-800 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {isSubmitting ? (
            <Loader2 className="size-5 animate-spin" />
          ) : (
            <>
              Sign in <ArrowRight className="size-5" />
            </>
          )}
        </Button>
      </div>
    </form>
  );
}
