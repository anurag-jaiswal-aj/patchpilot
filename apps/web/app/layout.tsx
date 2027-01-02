import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "PatchPilot — Verification & Remediation Control Plane",
  description: "Deterministic pre-merge verification gate & autonomous CI remediation console.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-black text-neutral-100 antialiased">{children}</body>
    </html>
  );
}
