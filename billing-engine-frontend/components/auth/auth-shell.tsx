import type { ReactNode } from "react";
import Image from "next/image";
import Link from "next/link";

import { AuthBrandPanel } from "@/components/auth/auth-brand-panel";

type AuthShellProps = {
  title: string;
  subtitle: string;
  children: ReactNode;
};

export function AuthShell({ title, subtitle, children }: AuthShellProps) {
  return (
    <main className="grid min-h-dvh lg:grid-cols-2">
      <section className="flex flex-col bg-white px-6 py-8 sm:px-12 lg:px-16 xl:px-24">
        <header className="flex items-center">
          <Link href="/" className="inline-flex items-center gap-3">
            <Image
              src="/images/logo.png"
              alt=""
              width={989}
              height={623}
              priority
              className="h-9 w-auto"
            />
            <span className="text-2xl font-bold tracking-tight text-neutral-950">
              BillEngine
            </span>
          </Link>
        </header>

        <div className="mx-auto my-auto w-full max-w-122.5 py-10">
          <h1 className="text-4xl font-bold tracking-tight text-neutral-950">
            {title}
          </h1>
          <p className="mt-3 text-[14px] text-neutral-500">{subtitle}</p>
          <div className="mt-8">{children}</div>
        </div>
      </section>

      <AuthBrandPanel />
    </main>
  );
}
