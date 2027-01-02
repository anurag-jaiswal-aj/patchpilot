import { BenchmarkExplorer } from "@/components/benchmark-explorer";
import { TopNav } from "@/components/top-nav";

export default function BenchmarksPage() {
  return (
    <div className="flex min-h-screen flex-col overflow-x-hidden bg-black text-neutral-100">
      <TopNav />
      <main className="flex-1">
        <BenchmarkExplorer />
      </main>
    </div>
  );
}
