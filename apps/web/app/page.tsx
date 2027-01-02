import { ControlPlane } from "@/components/control-plane";
import { TopNav } from "@/components/top-nav";

export default function HomePage() {
  return (
    <div className="flex min-h-screen flex-col overflow-x-hidden bg-black text-neutral-100">
      <TopNav />
      <div className="flex min-h-0 flex-1 flex-col">
        <ControlPlane />
      </div>
    </div>
  );
}
