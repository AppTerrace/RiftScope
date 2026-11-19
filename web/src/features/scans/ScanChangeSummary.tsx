import { useState } from "react";

import { SeverityBadge } from "@/components/ui";
import { FindingDetailDialog } from "@/features/findings/FindingDetailDialog";
import { absoluteTime } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { ScanFindingBrief, ScanSummary } from "@/lib/types_scans";
import { cweLabel } from "@/lib/labels";

const GROUPS: {
  key: "new" | "reopened" | "no_longer_observed";
  label: string;
  hint: string;
  tone?: "danger";
}[] = [
  { key: "new", label: "New", hint: "Reported for the first time by this run" },
  { key: "reopened", label: "Reopened", hint: "Closed as fixed, and seen again by this run", tone: "danger" },
  {
    key: "no_longer_observed",
    label: "No longer observed",
    hint: "Reported by the previous run; this run looked and did not see them",
  },
];

/** The counts and lists a change summary carries, whatever produced it. */
export type ChangeSummary = Pick<ScanSummary, "counts" | "new" | "reopened" | "no_longer_observed">;

/** What this run changed against the target's previous completed scan: new
 *  findings, regressions, and findings it looked for and no longer saw.
 *
 *  The APK analysis shows the same summary against the previous build of an
 *  app; it passes `since` (the caption) and `notCheckedWhy` in its own words. */
export function ScanChangeSummary({
  summary,
  since,
  notCheckedWhy = "outside what this run looked at (a narrower profile, selection or scope)",
  previous = "scan",
}: {
  summary: ScanSummary | ChangeSummary;
  /** The caption on the right of the header; defaults to the scan wording. */
  since?: string;
  notCheckedWhy?: string;
  /** What the thing compared against is called. */
  previous?: string;
}) {
  const [openGroup, setOpenGroup] = useState<(typeof GROUPS)[number]["key"] | null>(null);
  const [findingId, setFindingId] = useState<string | null>(null);
  const { counts } = summary;
  const scan = "previous_scan_id" in summary ? summary : null;
  const first = scan !== null && scan.previous_scan_id === null;
  const nothing = counts.new + counts.reopened + counts.no_longer_observed === 0;
  const shown: ScanFindingBrief[] = openGroup ? summary[openGroup] : [];
  const caption =
    since ??
    (first
      ? "First completed scan of this target — everything it found is new"
      : `Since the previous completed scan${
          scan?.previous_finished_at ? ` (${absoluteTime(scan.previous_finished_at)})` : ""
        }`);

  return (
    <section aria-label="What changed" className="rounded-[var(--radius-md)] border border-border">
      <header className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border px-3 py-2">
        <span className="label-mono">What changed</span>
        <span className="text-xs text-fg-muted">{caption}</span>
      </header>
      <div className="grid grid-cols-3 gap-px bg-border">
        {GROUPS.map((g) => {
          const n = counts[g.key];
          const active = openGroup === g.key;
          return (
            <button
              key={g.key}
              type="button"
              disabled={n === 0}
              aria-expanded={n > 0 ? active : undefined}
              title={g.hint}
              onClick={() => setOpenGroup(active ? null : g.key)}
              className={cn(
                "bg-surface px-3 py-2.5 text-left",
                n > 0 && "hover:bg-surface-hover",
                active && "bg-bg-subtle",
              )}
            >
              <div
                className={cn(
                  "text-xl font-medium tabular-nums",
                  n === 0 ? "text-fg-subtle" : g.tone === "danger" ? "text-danger" : "text-fg",
                )}
              >
                {n}
              </div>
              <div className="label-mono mt-0.5">{g.label}</div>
            </button>
          );
        })}
      </div>
      {shown.length > 0 && (
        <ul className="divide-y divide-border border-t border-border">
          {shown.map((f) => (
            <li key={f.id}>
              <button
                type="button"
                className="flex w-full items-start gap-2.5 px-3 py-2 text-left hover:bg-bg-subtle"
                onClick={() => setFindingId(f.id)}
              >
                <SeverityBadge severity={f.severity} />
                <span className="min-w-0">
                  <span className="block text-sm text-fg">{f.title}</span>
                  <span className="block truncate font-mono text-xs text-fg-subtle">
                    {[cweLabel(f.cwe), f.endpoint].filter(Boolean).join(" · ")}
                  </span>
                </span>
              </button>
            </li>
          ))}
          {openGroup && counts[openGroup] > shown.length && (
            <li className="px-3 py-1.5 text-xs text-fg-subtle">
              and {counts[openGroup] - shown.length} more — see the target's findings.
            </li>
          )}
        </ul>
      )}
      <p className="border-t border-border px-3 py-2 text-xs text-fg-muted">
        {nothing && !first ? "Nothing changed: " : ""}
        {counts.unchanged} seen again unchanged.
        {counts.not_checked > 0 &&
          ` ${counts.not_checked} from the previous ${previous} ${
            counts.not_checked === 1 ? "was" : "were"
          } ${notCheckedWhy}, so ${
            counts.not_checked === 1 ? "it is" : "they are"
          } not counted as gone.`}
      </p>
      <FindingDetailDialog findingId={findingId} open={!!findingId} onOpenChange={(o) => !o && setFindingId(null)} />
    </section>
  );
}
