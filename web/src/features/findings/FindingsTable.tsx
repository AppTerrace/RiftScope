import type { MouseEvent, ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";

import {
  Checkbox,
  EmptyState,
  ErrorState,
  SeverityBadge,
  SortTh,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import { dateTime } from "@/lib/format";
import { targetPath } from "@/lib/nav";
import type { FindingRow } from "@/lib/types";
import type { SortState } from "@/lib/useSort";
import { FindingMarkers, FindingStatusDot, PriorityBadge } from "./FindingMarkers";
import type { FindingSortKey } from "./findingSort";
import { findingPath, foundByLabel, shortDate, shownParam } from "./lifecycle";

/** The rows a list has ticked, and how to tick them. */
export interface Selection {
  selected: ReadonlySet<string>;
  toggle: (id: string) => void;
  /** Tick or untick every row given (the page on screen). */
  setAll: (ids: string[], on: boolean) => void;
}

type Column = "prio" | "target" | "found" | "owner" | "cvss" | "seen" | "status";

/* The table fits its panel by dropping its least needed columns as the panel
   narrows (container queries on each cell): Last seen first, then the CVSS 4.0
   score and the owner, then where it was found by; the target stays to tablet
   width. On a phone the status moves under the finding's title. A target's
   own list has no target column and drops later. */
const HIDE: Record<"queue" | "target", Record<Column, string>> = {
  queue: {
    seen: "@max-5xl:hidden",
    cvss: "@max-4xl:hidden",
    owner: "@max-4xl:hidden",
    found: "@max-3xl:hidden",
    target: "@max-xl:hidden",
    prio: "@max-lg:hidden",
    status: "@max-md:hidden",
  },
  target: {
    seen: "@max-4xl:hidden",
    cvss: "@max-3xl:hidden",
    owner: "@max-3xl:hidden",
    found: "@max-2xl:hidden",
    target: "hidden",
    prio: "@max-md:hidden",
    status: "@max-md:hidden",
  },
};

const stop = (e: MouseEvent) => e.stopPropagation();

export function FindingsTable({
  rows,
  isPending,
  isError,
  error,
  onRetry,
  showHost = true,
  emptyTitle = "No findings",
  emptyDescription = "Run a scan on a verified, ready target to surface findings.",
  emptyAction,
  sort,
  onSort,
  selection,
  label,
}: {
  rows: FindingRow[] | undefined;
  isPending: boolean;
  isError: boolean;
  error?: unknown;
  onRetry?: () => void;
  showHost?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: ReactNode;
  /** With both, the headers sort; the caller passes rows already sorted. */
  sort?: SortState<FindingSortKey>;
  onSort?: (key: FindingSortKey) => void;
  /** Rows can be ticked for a bulk change. */
  selection?: Selection;
  /** The table's accessible name. */
  label?: string;
}) {
  const navigate = useNavigate();
  // A client viewer reads findings but not targets: for them the target is
  // text, not a link to a page that would send them back to the overview.
  const linkTarget = useAuth().can("targets:read");
  const hide = HIDE[showHost ? "queue" : "target"];
  const head = (key: FindingSortKey, text: string, className?: string) =>
    sort && onSort ? (
      <SortTh sortKey={key} sort={sort} onSort={onSort} className={className}>
        {text}
      </SortTh>
    ) : (
      <Th className={className}>{text}</Th>
    );

  if (isPending) return <TableSkeleton rows={5} cols={showHost ? 6 : 4} />;
  if (isError) return <ErrorState message={(error as Error)?.message} onRetry={onRetry} />;
  if (!rows || rows.length === 0)
    return <EmptyState title={emptyTitle} description={emptyDescription} action={emptyAction} />;

  // The CVSS 4.0 column only where a finding on the page has been rated.
  const rated = rows.some((f) => f.cvss4_score > 0);
  const ticked = selection ? rows.filter((f) => selection.selected.has(f.id)).length : 0;

  return (
    <Table framed={false} aria-label={label}>
      <Thead>
        <Tr>
          {selection && (
            <Th className="w-9 pr-0">
              <Checkbox
                aria-label="Select every finding on this page"
                checked={ticked === 0 ? false : ticked === rows.length ? true : "indeterminate"}
                onCheckedChange={() =>
                  selection.setAll(
                    rows.map((f) => f.id),
                    ticked < rows.length,
                  )
                }
              />
            </Th>
          )}
          {head("prio", "Prio", cn("w-14", hide.prio))}
          {head("finding", "Finding")}
          {showHost && head("host", "Target", hide.target)}
          <Th className={hide.found}>Found by</Th>
          {head("status", "Status", hide.status)}
          <Th className={hide.owner}>Owner</Th>
          {rated && head("cvss", "CVSS 4.0", hide.cvss)}
          {head("seen", "Last seen", cn("text-right", hide.seen))}
        </Tr>
      </Thead>
      <Tbody>
        {rows.map((f) => {
          const path = findingPath(f.id);
          const on = selection?.selected.has(f.id) ?? false;
          const param = shownParam(f);
          const where = [f.endpoint, param, f.cwe, f.cve].filter(Boolean);
          const found = foundByLabel(f);
          const again =
            f.last_seen_by && f.found_by && f.last_seen_by.scan_id !== f.found_by.scan_id
              ? shortDate(f.last_seen_by.finished_at)
              : "";
          return (
            <Tr
              key={f.id}
              aria-label={`Open finding: ${f.title}`}
              aria-selected={selection ? on : undefined}
              className={cn("cursor-pointer [&>td]:align-top", on && "bg-accent-weak/50")}
              onClick={() => navigate(path)}
            >
              {selection && (
                <Td className="w-9 pr-0" onClick={stop}>
                  <Checkbox
                    aria-label={`Select ${f.title}`}
                    checked={on}
                    onCheckedChange={() => selection.toggle(f.id)}
                    className="mt-0.5"
                  />
                </Td>
              )}
              <Td className={hide.prio}>
                {f.priority ? <PriorityBadge priority={f.priority} /> : <span className="text-fg-subtle">—</span>}
              </Td>
              <Td className="min-w-48">
                <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
                  <SeverityBadge severity={f.severity} />
                  <Link
                    to={path}
                    onClick={stop}
                    className="font-medium text-fg hover:underline focus-visible:underline"
                  >
                    {f.title}
                  </Link>
                  <FindingMarkers finding={f} />
                </div>
                {where.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-x-1.5 font-mono text-xs text-fg-subtle">
                    {where.map((part, i) => (
                      <span key={i} className="min-w-0 [overflow-wrap:anywhere]">
                        {i > 0 && "· "}
                        {part}
                      </span>
                    ))}
                  </div>
                )}
                <div className="mt-1 @md:hidden">
                  <FindingStatusDot status={f.status} />
                </div>
              </Td>
              {showHost && (
                <Td className={hide.target}>
                  {linkTarget ? (
                    <Link
                      to={targetPath(f.project_id, f.target_id)}
                      onClick={stop}
                      className="text-fg hover:underline"
                    >
                      {f.target_label || f.target_hostname}
                    </Link>
                  ) : (
                    <span className="text-fg">{f.target_label || f.target_hostname}</span>
                  )}
                  {f.target_label && (
                    <div className="max-w-48 truncate font-mono text-xs text-fg-subtle" title={f.target_hostname}>
                      {f.target_hostname}
                    </div>
                  )}
                </Td>
              )}
              <Td className={hide.found}>
                {found ? (
                  <>
                    <div className="whitespace-nowrap text-fg">{found}</div>
                    {f.found_by?.finished_at && (
                      <div className="text-xs text-fg-muted">
                        {shortDate(f.found_by.finished_at)}
                        {again && `, seen again ${again}`}
                      </div>
                    )}
                  </>
                ) : (
                  <span className="text-fg-subtle">—</span>
                )}
              </Td>
              <Td className={hide.status}>
                <FindingStatusDot status={f.status} />
              </Td>
              <Td className={hide.owner}>
                <span className="text-fg-muted">{f.assignee_name || "—"}</span>
              </Td>
              {rated && (
                <Td className={cn("font-mono text-xs tabular-nums text-fg", hide.cvss)}>
                  {f.cvss4_score > 0 ? (
                    <span className="inline-flex items-center gap-1">
                      {f.cvss4_score.toFixed(1)}
                      <span
                        aria-hidden
                        title={f.severity_confirmed ? "Confirmed by a person" : "Proposed by the engine"}
                        className={cn(
                          "size-1.5 rounded-full",
                          f.severity_confirmed ? "bg-accent-line" : "border border-fg-subtle",
                        )}
                      />
                    </span>
                  ) : (
                    "—"
                  )}
                </Td>
              )}
              <Td className={cn("text-right", hide.seen)}>
                <span
                  className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums"
                  title={dateTime(f.last_seen_at)}
                >
                  {shortDate(f.last_seen_at)}
                </span>
              </Td>
            </Tr>
          );
        })}
      </Tbody>
    </Table>
  );
}
