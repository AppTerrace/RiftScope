/* A run's status in a list, with one look wherever runs are listed: the
   Scans page, a project's targets, the Targets page. Loud only where someone
   should look (a run at work, a plan that waits for a decision, a run that
   failed or was halted) and quiet where all is well. Its words say it; the
   colour never says it alone. */
import { Ban, Check, Clock, Hourglass, Square, X } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { Badge, Spinner } from "@/components/ui";
import { cn } from "@/lib/cn";
import { scanPath } from "@/lib/nav";
import type { ScanProgress, ScanStatus } from "@/lib/types";
import { engineAtWork, stageLabel } from "./stages";

/** The pulsing dot of a run at work. */
export function LiveDot({ className }: { className?: string }) {
  return (
    <span
      aria-hidden
      className={cn("size-[7px] shrink-0 rounded-full bg-accent-line animate-[rs-pulse_1.6s_ease-in-out_infinite]", className)}
    />
  );
}

type Look = "live" | "waiting" | "decision" | "bad" | "quiet";

const LOOK: Record<Look, string> = {
  live: "border-accent-line/50 bg-accent-weak text-accent-text",
  waiting: "border-transparent bg-surface-active text-fg-muted",
  decision: "border-transparent bg-[color-mix(in_srgb,var(--sev-medium)_12%,var(--surface))] text-sev-medium",
  bad: "border-transparent bg-danger-weak text-danger",
  // No fill, the same padding as the rest: icons stay in one column down a list.
  quiet: "border-transparent font-normal text-fg [&_svg]:text-fg-muted",
};

function lookOf(status: ScanStatus): { look: Look; icon: ReactNode } {
  switch (status) {
    case "running":
      return { look: "live", icon: <LiveDot /> };
    case "queued":
    case "approved":
      return { look: "waiting", icon: <Clock aria-hidden /> };
    case "awaiting_approval":
      return { look: "decision", icon: <Hourglass aria-hidden /> };
    case "failed":
    case "killed":
    case "blocked":
      return { look: "bad", icon: <X aria-hidden /> };
    case "cancelled":
      return { look: "waiting", icon: <Square aria-hidden /> };
    case "rejected":
      return { look: "quiet", icon: <Ban aria-hidden /> };
    default:
      return { look: "quiet", icon: <Check aria-hidden /> };
  }
}

/** A run's status as a chip; `label` says it in other words where the list
 *  needs them ("Round 3 awaiting approval"). A completed run that did not
 *  finish its plan says so beside it. */
export function RunStatusChip({
  status,
  label,
  partial = false,
  className,
}: {
  status: ScanStatus;
  label: string;
  partial?: boolean;
  className?: string;
}) {
  const { look, icon } = lookOf(status);
  return (
    <span className={cn("inline-flex max-w-full items-center gap-1.5", className)}>
      <span
        className={cn(
          "inline-flex h-[22px] max-w-full items-center gap-1.5 rounded-[var(--radius-sm)] border px-2 text-xs font-medium whitespace-nowrap",
          "[&_svg]:size-3.5 [&_svg]:shrink-0",
          LOOK[look],
        )}
      >
        {icon}
        <span className="truncate">{label}</span>
      </span>
      {partial && (
        <Badge tone="outline" title="This run did not finish its plan">
          partial
        </Badge>
      )}
    </span>
  );
}

/** "Nuclei" for the stage at work, where the run says which. */
function stageAtWork(progress: ScanProgress | null | undefined): string | null {
  const engine = engineAtWork(progress);
  if (engine) return stageLabel(engine.phase);
  // As the Running now panel names it: the check the run reports, else its stage at work.
  const at = progress?.check ?? progress?.stages?.find((s) => s.state === "running")?.key;
  return at ? stageLabel(at) : null;
}

const clock = (iso: string) =>
  new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

/** A run at work, said in full in a list row: the stage it is in and where
 *  that is in the run, since when, and the way to watch it. */
export function LiveRunLine({
  scan,
}: {
  scan: { id: string; status: ScanStatus; progress?: ScanProgress | null; started_at: string | null };
}) {
  const p = scan.progress;
  const stage = stageAtWork(p);
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1.5 text-sm font-medium whitespace-nowrap text-fg">
        <Spinner className="text-accent-text" />
        Running{p?.step && p.steps ? ` · stage ${p.step} of ${p.steps}` : ""}
      </div>
      <div className="mt-0.5 flex items-center gap-2 whitespace-nowrap">
        <span className="font-mono text-2xs text-fg-subtle">
          {[stage, scan.started_at ? `since ${clock(scan.started_at)}` : ""].filter(Boolean).join(" · ")}
        </span>
        <Link
          to={scanPath(scan.id)}
          onClick={(e) => e.stopPropagation()}
          className="relative z-10 text-xs text-accent-text underline underline-offset-2 hover:text-fg"
        >
          Open the scan
        </Link>
      </div>
    </div>
  );
}

/** The foot of a row whose run is at work: how far it has come, as a line
 *  under the whole row. */
export function RunShareLine({ share }: { share: number | null }) {
  return (
    <div aria-hidden className="h-[3px] bg-border">
      {share !== null && (
        <div
          className="h-full bg-accent-line transition-[width] duration-[var(--dur-page)]"
          style={{ width: `${Math.max(2, Math.round(share * 100))}%` }}
        />
      )}
    </div>
  );
}
