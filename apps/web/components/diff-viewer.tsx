"use client";

import { FileCode2 } from "lucide-react";
import { parseUnifiedDiff } from "@/lib/diff";

interface DiffViewerProps {
  diff: string;
  hiddenByScrubber?: boolean;
}

export function DiffViewer({ diff, hiddenByScrubber = false }: DiffViewerProps) {
  const parsed = parseUnifiedDiff(diff);

  return (
    <section className="flex min-w-0 flex-col border border-neutral-800 bg-[#0a0a0a]">
      <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <FileCode2 className="h-3.5 w-3.5 text-neutral-400" />
          <h3 className="font-mono text-[11px] font-semibold tracking-widest text-neutral-200 uppercase">
            Unified Diff
          </h3>
        </div>
        {!hiddenByScrubber && parsed.files.length > 0 ? (
          <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
            <span className="text-neutral-500">
              {parsed.files.length} {parsed.files.length === 1 ? "file" : "files"}
            </span>
            <span className="text-emerald-400">+{parsed.added}</span>
            <span className="text-red-400">-{parsed.deleted}</span>
          </div>
        ) : null}
      </div>

      {hiddenByScrubber ? (
        <div className="px-4 py-6 font-mono text-xs text-neutral-500">
          Patch has not been generated yet at this replay position. Scrub forward past `patch`.
        </div>
      ) : parsed.files.length === 0 ? (
        <div className="px-4 py-6 font-mono text-xs text-neutral-500">
          No diff recorded for this run.
        </div>
      ) : (
        <div className="divide-y divide-neutral-800">
          {parsed.files.map((file) => (
            <div key={`${file.oldPath}-${file.newPath}`} className="bg-black">
              <div className="break-all border-b border-neutral-800 bg-[#111111] px-4 py-1.5 font-mono text-[11px] text-neutral-300">
                {file.newPath}
              </div>
              <div className="max-w-full overflow-x-auto">
                <table className="w-full border-collapse font-mono text-[11px] leading-5">
                  <tbody>
                    {file.hunks.map((hunk) => (
                      <HunkRows key={hunk.header} header={hunk.header} lines={hunk.lines} />
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function HunkRows({
  header,
  lines,
}: {
  header: string;
  lines: ReturnType<typeof parseUnifiedDiff>["files"][number]["hunks"][number]["lines"];
}) {
  return (
    <>
      <tr className="bg-neutral-950 text-neutral-500">
        <td colSpan={3} className="px-4 py-1 select-none">
          {header}
        </td>
      </tr>
      {lines.map((line, idx) => {
        const rowClass =
          line.kind === "add"
            ? "bg-emerald-950/35 text-emerald-300"
            : line.kind === "del"
              ? "bg-red-950/35 text-red-300"
              : "text-neutral-300";
        const marker = line.kind === "add" ? "+" : line.kind === "del" ? "-" : " ";
        return (
          <tr key={`${header}-${idx}`} className={rowClass}>
            <td className="w-10 border-r border-neutral-900 px-2 text-right text-[10px] text-neutral-600 select-none tabular-nums">
              {line.oldLine ?? ""}
            </td>
            <td className="w-10 border-r border-neutral-900 px-2 text-right text-[10px] text-neutral-600 select-none tabular-nums">
              {line.newLine ?? ""}
            </td>
            <td className="whitespace-pre px-3">
              <span className="mr-1.5 inline-block w-2 select-none opacity-70">{marker}</span>
              {line.content}
            </td>
          </tr>
        );
      })}
    </>
  );
}
