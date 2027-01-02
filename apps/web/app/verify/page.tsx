import { Suspense } from "react";
import { ProofVerifier } from "@/components/proof-verifier";
import { TopNav } from "@/components/top-nav";

export default function VerifyPage() {
  return (
    <div className="flex min-h-screen flex-col overflow-x-hidden bg-black text-neutral-100">
      <TopNav />
      <main className="flex-1">
        <Suspense
          fallback={
            <div className="mx-auto max-w-7xl px-4 py-6 font-mono text-xs text-neutral-400 sm:px-6">
              Loading client-side cryptographic verifier...
            </div>
          }
        >
          <ProofVerifier />
        </Suspense>
      </main>
    </div>
  );
}
