import { useQuery } from "@tanstack/react-query";
import { CalendarClock } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import {
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  Segmented,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import type { ScanScheduleRow } from "@/lib/types_scans";
import { usePagination } from "@/lib/usePagination";
import { partialResults } from "./coverage";
import { scanStatusLabel } from "./queue";
import { fullDate } from "./scanWords";

/** Every schedule the reader may see (GET /schedules). */
const SCHEDULES_KEY = ["schedules"] as const;

type Approval = { label: string; tone: "accent" | "neutral" | "danger" | "pending"; waits: boolean };

/** Where a schedule's standing approval stands, in words. */
function approvalOf(s: ScanScheduleRow): Approval {
  if (!s.enabled) return { label: s.last_result === "disabled" ? "Disabled" : "Paused", tone: "neutral", waits: false };
  if (s.approved_by && !s.approval_problem) {
    return { label: `Approved${s.approved_by_name ? ` by ${s.approved_by_name}` : ""}`, tone: "accent", waits: false };
  }
  if (s.approved_by) return { label: "Approval lapsed", tone: "danger", waits: true };
  return { label: "Waiting for approval", tone: "pending", waits: true };
}

/** When it runs next, or why it will not. */
function nextRun(s: ScanScheduleRow, a: Approval): string {
  if (a.waits) return "Not until approved";
  if (!s.enabled) return "—";
  return s.next_run_at ? fullDate(s.next_run_at) : "Not scheduled";
}

/** How the last firing went. */
function lastRun(s: ScanScheduleRow): string {
  if (s.last_result === "skipped") return `Skipped ${fullDate(s.last_run_at)}`;
  if (s.last_scan) {
    const label = partialResults(s.last_scan) ? "Partial" : scanStatusLabel(s.last_scan);
    return `${label} · ${fullDate(s.last_scan.finished_at ?? s.last_scan.created_at)}`;
  }
  return "Has not run";
}

/** The Schedules tab of the Scans page: every repeating scan, its cadence,
 *  next run, approval, target and project. A schedule is approved in
 *  Approvals; it is changed on its target's Runs tab. */
export function SchedulesList() {
  const { can } = useAuth();
  const [show, setShow] = useState<"all" | "waiting">("all");
  const query = useQuery({
    queryKey: SCHEDULES_KEY,
    queryFn: () => api.get<ScanScheduleRow[]>("/schedules"),
    refetchInterval: 30_000,
  });
  const all = useMemo(() => query.data ?? [], [query.data]);
  // Those that wait for a person first, then by when they run next.
  const sorted = useMemo(
    () =>
      [...all].sort(
        (a, b) =>
          Number(approvalOf(b).waits) - Number(approvalOf(a).waits) ||
          (a.next_run_at ?? "9").localeCompare(b.next_run_at ?? "9"),
      ),
    [all],
  );
  const waiting = sorted.filter((s) => approvalOf(s).waits);
  const shown = show === "waiting" ? waiting : sorted;
  const paging = usePagination(shown, 15);

  if (query.isPending) {
    return (
      <Panel className="overflow-hidden">
        <TableSkeleton rows={3} cols={5} />
      </Panel>
    );
  }
  if (query.isError) {
    return (
      <Panel>
        <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      </Panel>
    );
  }
  if (all.length === 0) {
    return (
      <Panel>
        <EmptyState
          icon={CalendarClock}
          title="No schedules yet"
          description={can("scans:run") ? "Repeat, in New scan, makes one." : "Repeating scans of your projects show here."}
        />
      </Panel>
    );
  }
  return (
    <div className="space-y-3">
      <Segmented<"all" | "waiting">
        label="Show schedules"
        value={show}
        onChange={(v) => {
          setShow(v);
          paging.setPage(1);
        }}
        options={[
          { value: "all", label: "All", count: all.length },
          { value: "waiting", label: "Waiting for approval", count: waiting.length },
        ]}
      />
      <Panel className="overflow-hidden">
        <Table
          framed={false}
          className="@max-3xl:[&_tr>*:nth-child(5)]:hidden @max-2xl:[&_tr>*:nth-child(3)]:hidden"
        >
          <Thead>
            <Tr>
              <Th>Schedule</Th>
              <Th>Target</Th>
              <Th>Next run</Th>
              <Th>Approval</Th>
              <Th>Last run</Th>
            </Tr>
          </Thead>
          <Tbody>
            {paging.pageItems.map((s) => {
              const a = approvalOf(s);
              return (
                <Tr key={s.id}>
                  <Td className="max-w-[16rem]">
                    <div className="truncate text-sm text-fg">{s.name}</div>
                    <div className="text-xs text-fg-subtle">
                      {s.cadence_label} · {SCAN_PROFILE[s.profile].label} · {SCAN_INTENSITY[s.intensity].label}
                    </div>
                  </Td>
                  <Td className="max-w-[16rem]">
                    <Link
                      to={`${targetPath(s.project_id, s.target_id)}?tab=runs`}
                      className="block truncate text-sm text-fg hover:underline"
                    >
                      {s.target_label || s.target_hostname}
                    </Link>
                    <div className="truncate text-xs text-fg-subtle">
                      {s.project_name}
                      {s.organization_name ? ` · ${s.organization_name}` : ""}
                    </div>
                  </Td>
                  <Td className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">{nextRun(s, a)}</Td>
                  <Td>
                    <StatusDot tone={a.tone} label={a.label} />
                    {a.waits && s.approval_problem && s.approved_by && (
                      <div className="mt-0.5 max-w-[16rem] text-xs text-fg-subtle">{s.approval_problem}</div>
                    )}
                    {a.waits && can("scans:run") && (
                      <Link to="/approvals?kind=schedule" className="mt-0.5 block text-xs text-fg underline underline-offset-2">
                        Review in Approvals
                      </Link>
                    )}
                  </Td>
                  <Td className="text-xs text-fg-muted">{lastRun(s)}</Td>
                </Tr>
              );
            })}
          </Tbody>
        </Table>
        <Pagination {...paging} />
      </Panel>
    </div>
  );
}
