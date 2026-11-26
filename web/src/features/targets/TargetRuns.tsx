/* The runs on a table of targets (a project's Targets panel, the Targets
   page): each target's newest run as a chip, or in full while it is at work,
   with the line of its progress under the row; and, above the table, a strip
   that counts what is happening now and narrows the table to it. */
import { Clock, Hourglass, X } from "lucide-react";
import type { ReactNode } from "react";

import { cn } from "@/lib/cn";
import type { ScanRow, ScanStatus } from "@/lib/types";
import type { RunFilter } from "./runFilters";
import { runShare, runWords } from "@/features/scans/liveScans";
import { LiveDot, LiveRunLine, RunShareLine, RunStatusChip } from "@/features/scans/RunStatus";

const STRIP: { key: RunFilter; words: string; icon: ReactNode; look: string }[] = [
  { key: "running", words: "running", icon: <LiveDot />, look: "border-accent-line/50 bg-accent-weak text-accent-text" },
  { key: "queued", words: "queued", icon: <Clock aria-hidden />, look: "border-border bg-surface text-fg-muted" },
  {
    key: "approval",
    words: "awaiting approval",
    icon: <Hourglass aria-hidden />,
    look: "border-transparent bg-[color-mix(in_srgb,var(--sev-medium)_12%,var(--surface))] text-sev-medium",
  },
  { key: "failed", words: "failed last run", icon: <X aria-hidden />, look: "border-transparent bg-danger-weak text-danger" },
];

/** "Now: 1 running · 1 queued · 1 awaiting approval · 1 failed last run",
 *  each a button that shows only those targets. Nothing when all is quiet. */
export function RunStrip({
  counts,
  value,
  onChange,
}: {
  counts: Record<RunFilter, number>;
  value: RunFilter | null;
  onChange: (filter: RunFilter | null) => void;
}) {
  const shown = STRIP.filter((s) => counts[s.key] > 0 || value === s.key);
  if (shown.length === 0) return null;
  return (
    <div
      role="group"
      aria-label="Runs on these targets now"
      className="flex flex-wrap items-center gap-2 border-b border-border px-3.5 py-2"
    >
      <span className="label-mono mr-1">Now</span>
      {shown.map((s) => (
        <button
          key={s.key}
          type="button"
          aria-pressed={value === s.key}
          onClick={() => onChange(value === s.key ? null : s.key)}
          className={cn(
            "inline-flex h-[26px] items-center gap-1.5 rounded-[var(--radius-md)] border px-2.5 text-xs font-medium whitespace-nowrap",
            "[&_svg]:size-3.5 [&_svg]:shrink-0 hover:brightness-95",
            s.look,
            value === s.key && "shadow-[inset_0_0_0_1.5px_currentColor]",
          )}
        >
          {s.icon}
          <span className="tabular-nums">{counts[s.key].toLocaleString()}</span>
          {s.words}
        </button>
      ))}
      {value && (
        <button
          type="button"
          className="ml-auto text-xs text-fg-muted underline underline-offset-2 hover:text-fg"
          onClick={() => onChange(null)}
        >
          Show every target
        </button>
      )}
    </div>
  );
}

/** A target's run in its table: the run at work in full (its stage and the
 *  way to watch it), else its status as a chip over `note` (when, and what
 *  it was), else `empty`. `label` says a chip in other words ("Analysed"). */
export function TargetRunCell({
  status,
  live,
  note,
  empty,
  label,
}: {
  status: ScanStatus | null | undefined;
  live?: ScanRow;
  note?: string;
  empty: ReactNode;
  label?: string;
}) {
  if (live?.status === "running") return <LiveRunLine scan={live} />;
  const run = live ?? (status ? { status, queue_position: null, progress: null } : null);
  if (!run) return <>{empty}</>;
  return (
    <div className="min-w-0">
      <RunStatusChip status={run.status} label={label ?? runWords(run)} />
      {note && <div className="mt-0.5 font-mono text-2xs whitespace-nowrap text-fg-subtle tabular-nums">{note}</div>}
    </div>
  );
}

/** The foot of a target's row while its run is at work: how far it has
 *  come, under the whole row. */
export function TargetRunFoot({ live, columns }: { live: ScanRow; columns: number }) {
  return (
    <tr aria-hidden>
      <td colSpan={columns} className="p-0">
        <RunShareLine share={runShare(live.progress)} />
      </td>
    </tr>
  );
}
