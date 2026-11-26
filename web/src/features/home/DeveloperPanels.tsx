import { Check, ShieldCheck, X } from "lucide-react";
import { Link } from "react-router-dom";

import {
  EmptyState,
  ErrorState,
  Panel,
  PanelHeader,
  Skeleton,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import type { DecidedScan, RetestedFinding, ScheduleRow } from "@/features/approvals/types";
import { absoluteTime } from "@/lib/format";
import { TARGET_TYPE } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import type { TargetRow } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";
import { findingsByTarget, nextRun, recentlyRetested } from "./developer";
import { fmt, severityWords, shortDate } from "./format";
import { SeverityBar } from "./SeverityBar";

/** A developer's open findings, target by target: how many are assigned to
 *  them and how severe, the fixes they claimed, those that came back, and
 *  when the target is scanned next (which checks a claimed fix again). */
export function YourFindingsByTarget({
  rows,
  pending,
  error,
  onRetry,
  targets,
  schedules,
  scans,
}: {
  rows: readonly RetestedFinding[] | undefined;
  pending: boolean;
  error?: Error | null;
  onRetry?: () => void;
  targets: readonly TargetRow[] | undefined;
  schedules: readonly ScheduleRow[] | undefined;
  scans: readonly DecidedScan[] | undefined;
}) {
  const now = useNow(true, 60_000);
  const byId = new Map((targets ?? []).map((t) => [t.id, t]));
  const groups = findingsByTarget(rows ?? []);
  return (
    <Panel className="@container overflow-hidden">
      <PanelHeader
        title="Your findings by target"
        info="The open findings assigned to you, on each target: how severe, which fixes you claimed, which came back, and when the target is scanned next. A scan, or a tester's retest, checks a claimed fix."
        actions={
          <Link to="/findings?view=mine" className="text-xs text-fg-muted hover:text-fg hover:underline">
            All your findings
          </Link>
        }
      />
      {pending ? (
        <TableSkeleton rows={2} cols={5} />
      ) : error ? (
        <ErrorState message={error.message} onRetry={onRetry} />
      ) : groups.length === 0 ? (
        <EmptyState icon={ShieldCheck} title="No finding is assigned to you" className="py-10" />
      ) : (
        <Table
          framed={false}
          aria-label="Your findings by target"
          // Narrow: the counts of claimed and reopened fixes go; the target keeps them in words.
          className="@max-xl:[&_tr>*:nth-child(3)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden"
        >
          <Thead>
            <Tr>
              <Th>Target</Th>
              <Th>Assigned to you</Th>
              <Th className="text-right">Fix claimed</Th>
              <Th className="text-right">Reopened</Th>
              <Th>Next scan</Th>
            </Tr>
          </Thead>
          <Tbody>
            {groups.map((g) => {
              const t = byId.get(g.targetId);
              const next = nextRun(g.targetId, schedules ?? [], scans ?? [], now);
              return (
                <Tr key={g.targetId}>
                  <Td className="py-2.5 align-top">
                    <Link
                      to={targetPath(g.projectId, g.targetId)}
                      className="font-medium text-fg hover:underline [overflow-wrap:anywhere]"
                    >
                      {g.name}
                    </Link>
                    {t && <span className="block text-xs text-fg-subtle">{TARGET_TYPE[t.type]}</span>}
                  </Td>
                  <Td className="py-2.5 align-top @xl:min-w-[11rem]">
                    <span className="block text-sm text-fg">
                      <span className="font-medium tabular-nums">{fmt(g.total)}</span> open ·{" "}
                      <span className="text-fg-muted">{severityWords(g.open)}</span>
                    </span>
                    <SeverityBar counts={g.open} className="mt-1.5" />
                  </Td>
                  <Td className="py-2.5 text-right align-top tabular-nums">{fmt(g.claimed)}</Td>
                  <Td className={`py-2.5 text-right align-top tabular-nums ${g.reopened > 0 ? "text-danger" : ""}`}>
                    {fmt(g.reopened)}
                  </Td>
                  <Td className="py-2.5 align-top text-sm whitespace-nowrap text-fg-muted">
                    {next ? (
                      next.at ? (
                        <time dateTime={next.at} title={absoluteTime(next.at)}>
                          {next.label}
                        </time>
                      ) : (
                        next.label
                      )
                    ) : (
                      "Not planned"
                    )}
                  </Td>
                </Tr>
              );
            })}
          </Tbody>
        </Table>
      )}
    </Panel>
  );
}

/** The fixes of theirs a retest checked lately: held, or still there. */
export function RecentlyRetested({ rows, pending }: { rows: readonly RetestedFinding[]; pending: boolean }) {
  const now = useNow(true, 60_000);
  const lines = recentlyRetested(rows, now);
  return (
    <Panel className="overflow-hidden">
      <PanelHeader title="Recently retested" />
      {pending ? (
        <div role="status" aria-label="Loading" className="space-y-3 p-3.5">
          <Skeleton className="w-48" />
          <Skeleton className="w-40" />
        </div>
      ) : lines.length === 0 ? (
        <p className="px-3.5 py-3 text-sm text-fg-muted">No fix of yours was retested in the last two weeks.</p>
      ) : (
        <ul aria-label="Recently retested" className="divide-y divide-border">
          {lines.map((f) => {
            const held = f.retest_reproduced === false;
            return (
              <li key={f.id} className="flex items-start gap-2 px-3.5 py-2.5">
                {held ? (
                  <Check className="mt-0.5 size-4 shrink-0 text-accent-text" aria-hidden />
                ) : (
                  <X className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
                )}
                <div className="min-w-0 text-sm">
                  <p className="text-fg [overflow-wrap:anywhere]">
                    <span className="font-medium">{held ? "Fixed" : "Still there"}</span> ·{" "}
                    <Link to={`/findings/${f.id}`} className="hover:underline">
                      {f.title}
                    </Link>
                  </p>
                  <p className="text-xs text-fg-muted">
                    {f.target_label || f.target_hostname} · retest,{" "}
                    <time dateTime={f.last_retest_at!} title={absoluteTime(f.last_retest_at!)}>
                      {shortDate(f.last_retest_at!, now)}
                    </time>
                  </p>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
