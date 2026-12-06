import Image from "next/image";
import { Zap } from "lucide-react";

const NOTCH = 72;
const R = 28;
const fillet = {
  width: R,
  height: R,
  background: `radial-gradient(circle at 100% 100%, transparent ${R - 1}px, #fff ${R}px)`,
};

export function AuthBrandPanel() {
  return (
    <aside className="hidden bg-white p-4 lg:sticky lg:top-0 lg:flex lg:h-dvh lg:self-start">
      <div className="relative isolate flex min-h-0 flex-1 flex-col justify-end overflow-hidden rounded-4xl bg-black text-white">
        <Image
          src="/images/auth-bg.png"
          alt=""
          fill
          priority
          sizes="50vw"
          className="object-cover object-top"
        />

        <div
          aria-hidden="true"
          className="absolute left-0 top-0 z-20 bg-white"
          style={{ width: NOTCH, height: NOTCH, borderBottomRightRadius: R }}
        />
        <span
          aria-hidden="true"
          className="absolute top-0 z-20"
          style={{ ...fillet, left: NOTCH }}
        />
        <span
          aria-hidden="true"
          className="absolute left-0 z-20"
          style={{ ...fillet, top: NOTCH }}
        />

        <div className="relative z-10 px-16 pb-[16vh] xl:px-24">
          <p className="text-xs font-medium uppercase tracking-[0.35em] text-neutral-400">
            BillEngine
          </p>
          <h2 className="mt-4 text-3xl font-bold tracking-tight xl:text-4xl">
            Welcome to BillEngine
          </h2>
          <p className="mt-4 max-w-100 text-sm font-medium leading-relaxed text-neutral-400">
            Powerful, reliable and developer-friendly billing infrastructure for
            your applications.
          </p>

          <div className="mt-12 flex items-center gap-5 rounded-2xl border border-white/10 bg-white/5 p-5 backdrop-blur-sm">
            <div className="flex size-14 shrink-0 items-center justify-center rounded-xl bg-white/10">
              <Zap className="size-6 fill-white" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="font-semibold">
                Start building, we&apos;ll handle the billing
              </p>
              <p className="mt-1 max-w-62.5 text-xs text-neutral-400">
                Automate payments, manage subscriptions, and scale with
                confidence.
              </p>
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}
