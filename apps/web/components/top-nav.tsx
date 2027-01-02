"use client";

import { BarChart3, ShieldCheck, Terminal } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";

interface NavItem {
  href: string;
  label: string;
  shortLabel: string;
  icon: "terminal" | "verify" | "benchmarks";
}

const NAV_ITEMS: readonly NavItem[] = [
  { href: "/", label: "Control Plane", shortLabel: "Console", icon: "terminal" },
  { href: "/verify", label: "Proof Verifier", shortLabel: "Verifier", icon: "verify" },
  { href: "/benchmarks", label: "Benchmarks", shortLabel: "Benchmarks", icon: "benchmarks" },
];

function renderNavIcon(icon: NavItem["icon"]) {
  switch (icon) {
    case "terminal":
      return <Terminal className="h-3.5 w-3.5 shrink-0" />;
    case "verify":
      return <ShieldCheck className="h-3.5 w-3.5 shrink-0" />;
    case "benchmarks":
      return <BarChart3 className="h-3.5 w-3.5 shrink-0" />;
  }
}

export function TopNav() {
  const pathname = usePathname();

  return (
    <nav
      aria-label="Primary navigation"
      className="sticky top-0 z-30 border-b border-neutral-800 bg-[#050505]/95 backdrop-blur"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 sm:px-6">
        <div className="flex min-w-0 items-center gap-2.5">
          <Link
            href="/"
            className="flex items-center gap-2 font-mono text-xs font-semibold tracking-wider text-neutral-100 uppercase hover:text-white"
          >
            <span className="inline-flex h-5 w-5 items-center justify-center border border-emerald-500/40 bg-emerald-500/10 text-[10px] font-bold text-emerald-400">
              PP
            </span>
            <span>PatchPilot</span>
          </Link>
          <span className="hidden border border-neutral-800 bg-neutral-950 px-1.5 py-0.5 font-mono text-[10px] text-neutral-400 sm:inline-block">
            ZERO-TRUST CI
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {NAV_ITEMS.map((item) => {
            const active =
              item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`inline-flex items-center gap-1.5 border px-2.5 py-1 font-mono text-xs transition-colors ${
                  active
                    ? "border-neutral-600 bg-neutral-900 text-neutral-100"
                    : "border-neutral-800 bg-black text-neutral-400 hover:border-neutral-700 hover:text-neutral-200"
                }`}
              >
                {renderNavIcon(item.icon)}
                <span className="hidden sm:inline">{item.label}</span>
                <span className="sm:hidden">{item.shortLabel}</span>
              </Link>
            );
          })}
        </div>
      </div>
    </nav>
  );
}
