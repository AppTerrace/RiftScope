import { Eye } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { SampleBadge } from "@/features/sample/SampleBadge";
import { cn } from "@/lib/cn";
import type { Target } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { TargetAddress } from "./TargetAddress";

/** A target in a table: its name first — its label, or its address when it
 *  has none — as the link to its page, and its address under it, on one line
 *  however long (see TargetAddress). The cell must let it shrink
 *  (`TARGET_CELL`). `children` go under the address (what a narrow table
 *  folds in from its hidden columns). `watch`: where the target's watch
 *  stands, marked beside the name. */
export function TargetName({
  target,
  to,
  watch,
  children,
}: {
  target: Pick<Target, "label" | "base_url" | "is_sample">;
  to: string;
  watch?: TargetSummary["watch"];
  children?: ReactNode;
}) {
  return (
    <>
      <div className="flex min-w-0 items-center gap-1.5">
        {/* A real link, so a row is reached by keyboard and opens in a new tab. */}
        <Link
          to={to}
          onClick={(e) => e.stopPropagation()}
          className={cn(
            "block min-w-0 truncate text-fg hover:underline",
            target.label ? "text-sm font-medium" : "font-mono text-xs",
          )}
        >
          {target.label || <TargetAddress baseUrl={target.base_url} />}
        </Link>
        {target.is_sample && <SampleBadge />}
        {watch && <WatchMark state={watch} />}
      </div>
      {target.label && (
        <div className="min-w-0 font-mono text-2xs text-fg-subtle">
          <TargetAddress baseUrl={target.base_url} />
        </div>
      )}
      {children}
    </>
  );
}

const WATCH_MARK: Record<NonNullable<TargetSummary["watch"]>, string> = {
  active: "Watched",
  awaiting_approval: "Watch awaiting approval",
  paused: "Watch paused",
};

/** The mark a watched target carries in a list: lit while its schedules run,
 *  dim while they wait for approval or are paused. */
export function WatchMark({ state }: { state: NonNullable<TargetSummary["watch"]> }) {
  return (
    <span
      role="img"
      aria-label={WATCH_MARK[state]}
      title={WATCH_MARK[state]}
      className={cn("inline-flex shrink-0", state === "active" ? "text-accent-text" : "text-fg-subtle")}
    >
      <Eye className="size-3.5" aria-hidden />
    </span>
  );
}
