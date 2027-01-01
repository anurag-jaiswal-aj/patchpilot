import type { ParsedDiff, ParsedDiffFile, ParsedDiffHunk } from "./types";

const HUNK_HEADER_RE = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/;

function stripDiffPrefix(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("a/") || trimmed.startsWith("b/")) {
    return trimmed.slice(2);
  }
  return trimmed;
}

export function parseUnifiedDiff(diff: string): ParsedDiff {
  const files: ParsedDiffFile[] = [];
  let added = 0;
  let deleted = 0;

  if (!diff.trim()) {
    return { files, added, deleted };
  }

  let currentFile: ParsedDiffFile | null = null;
  let currentHunk: ParsedDiffHunk | null = null;
  let oldLine = 0;
  let newLine = 0;

  for (const line of diff.split("\n")) {
    if (line.startsWith("--- ")) {
      currentFile = {
        oldPath: stripDiffPrefix(line.slice(4)),
        newPath: stripDiffPrefix(line.slice(4)),
        hunks: [],
      };
      currentHunk = null;
      files.push(currentFile);
      continue;
    }

    if (line.startsWith("+++ ") && currentFile) {
      currentFile.newPath = stripDiffPrefix(line.slice(4));
      continue;
    }

    if (line.startsWith("@@ ") && currentFile) {
      const match = HUNK_HEADER_RE.exec(line);
      oldLine = match?.[1] ? Number.parseInt(match[1], 10) : 1;
      newLine = match?.[2] ? Number.parseInt(match[2], 10) : 1;
      currentHunk = { header: line, lines: [] };
      currentFile.hunks.push(currentHunk);
      continue;
    }

    if (!currentHunk) {
      continue;
    }

    if (line.startsWith("+")) {
      added += 1;
      currentHunk.lines.push({
        kind: "add",
        content: line.slice(1),
        oldLine: null,
        newLine,
      });
      newLine += 1;
    } else if (line.startsWith("-")) {
      deleted += 1;
      currentHunk.lines.push({
        kind: "del",
        content: line.slice(1),
        oldLine,
        newLine: null,
      });
      oldLine += 1;
    } else if (line.startsWith(" ") || line === "") {
      if (line === "" && currentHunk.lines.length === 0) {
        continue;
      }
      currentHunk.lines.push({
        kind: "context",
        content: line.startsWith(" ") ? line.slice(1) : "",
        oldLine,
        newLine,
      });
      oldLine += 1;
      newLine += 1;
    }
  }

  return { files, added, deleted };
}
