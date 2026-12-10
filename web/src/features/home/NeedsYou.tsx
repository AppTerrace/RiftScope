import { CircleCheck } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, EmptyState, ErrorState, Panel, PanelHeader, Skeleton } from "@/components/ui";
import { cn } from "@/lib/cn";
import { absoluteTime } from "@/lib/format";
import { useNow } from "@/lib/useNow";
import { when } from "./format";
import type { NeedItem, NeedTone } from "./useNeedsYou";

const DOT: Record<NeedTone, string> = {
  accent: "bg-accent-line",
  danger: "bg-danger",
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
  neutral: "bg-fg-subtle",
  waiting: "border border-fg-subtle bg-transparent",
};

/** What waits for the signed-in person, one row each, with the one action
 *  it takes. `footer` follows the rows (e.g. the rest of a long list). */
export function NeedsYou({
  items,
  isLoading,
  footer,
  failed,
}: {
  items: NeedItem[];
  isLoading: boolean;
  footer?: ReactNode;
  /** Part of the list could not be read: said in place of "nothing needs
   *  you", and above the rows that were read. */
  failed?: { error: unknown; refetch: () => void };
}) {
  const now = useNow(true, 60_000);
  const count = items.filter((i) => !i.waiting).length;
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Needs you"
        info="What waits for you, for what your role can act on: plans, rounds, letters, schedules and AI proposals to decide, a plan of yours that was rejected, findings to triage or fix, fixes to retest. Each row opens the list or the record it is about. A row with a hollow dot waits for someone else, and is not counted."
        actions={!isLoading && count > 0 ? <Badge tone="accent" mono>{count}</Badge> : undefined}
      />
      {isLoading ? (
        <div role="status" aria-label="Loading" className="divide-y divide-border">
          {[0, 1, 2].map((i) => (
            <div key={i} className="flex h-[60px] items-center gap-3 px-3.5">
              <Skeleton className="size-2 rounded-full" />
              <Skeleton className="w-60" />
              <Skeleton className="ml-auto h-[26px] w-20" />
            </div>
          ))}
        </div>
      ) : failed && items.length === 0 ? (
        <ErrorState
          title="Couldn't check what needs you"
          message={failed.error instanceof Error ? failed.error.message : undefined}
          onRetry={failed.refetch}
          className="py-8"
        />
      ) : items.length === 0 ? (
        <EmptyState icon={CircleCheck} title="Nothing needs you right now" className="py-8" />
      ) : (
        <ul aria-label="Needs you" className="divide-y divide-border">
          {items.map((it) => (
            <li key={it.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-3.5 py-3">
              <div className="flex min-w-0 flex-[1_1_18rem] items-start gap-3">
                <span aria-hidden className={cn("mt-1.5 size-2 shrink-0 rounded-full", DOT[it.tone])} />
                <div className="min-w-0">
                  <p className="text-sm font-medium text-fg [overflow-wrap:anywhere]">{it.title}</p>
                  <p className="text-sm text-fg-muted [overflow-wrap:anywhere]">{it.detail}</p>
                </div>
              </div>
              <div className="ml-5 flex shrink-0 items-center gap-3 sm:ml-auto">
                {it.at && (
                  <time
                    dateTime={it.at}
                    title={absoluteTime(it.at)}
                    className="font-mono text-2xs whitespace-nowrap text-fg-subtle tabular-nums"
                  >
                    {when(it.at, now)}
                  </time>
                )}
                <Button asChild size="sm">
                  <Link to={it.to} aria-label={`${it.action}: ${it.title}`}>
                    {it.action}
                  </Link>
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}
      {footer}
    </Panel>
  );
}
