import { useQueries } from "@tanstack/react-query";
import { Crosshair, Plus } from "lucide-react";
import { Link } from "react-router-dom";

import { Button, EmptyState, ErrorState, Panel, PanelHeader, Table, TableSkeleton, Tbody, Td, Th, Thead, Tr } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { targetPath } from "@/lib/nav";
import { targetState } from "@/lib/targetState";
import type { Project, ScanRow } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";
import { fmt, hasRun, lastRuns, runLabel, severityWords, shortDate, targetName, total } from "./format";
import { SeverityBar } from "./SeverityBar";
import { TargetStateChip } from "./TargetStateChip";

/** Rows shown before "All targets". */
const SHOWN = 8;

const TONE_ORDER = { accent: 0, warning: 1, neutral: 2 } as const;

/** Most at risk first: critical outweighs any number of highs, and so on. */
const risk = (t: TargetSummary) =>
  t.open_findings.critical * 1e9 + t.open_findings.high * 1e6 + t.open_findings.medium * 1e3 + t.open_findings.low;

/** The targets of the projects under way (draft or active) — closed ones are
 *  on the Targets page — with their open findings, last run and whether they
 *  can be scanned now. Ready ones first, most at risk first. */
export function YourTargets({ projects, scans }: { projects: Project[] | undefined; scans: ScanRow[] | undefined }) {
  const now = useNow(true, 60_000);
  const { can } = useAuth();
  const current = (projects ?? []).filter((p) => p.status !== "closed");
  const only = current.length === 1 ? current[0] : undefined;
  // The project page's own list: it carries each target's open findings.
  const lists = useQueries({
    queries: current.map((p) => ({
      queryKey: ["project-targets", p.id],
      queryFn: () => api.get<TargetSummary[]>(`/projects/${p.id}/targets`),
    })),
  });
  const pending = !projects || lists.some((q) => q.isPending);
  const failed = lists.find((q) => q.isError);
  const runs = lastRuns(scans ?? []);
  const all = lists
    .flatMap((q) => q.data ?? [])
    .filter((t) => t.status !== "retired")
    .map((t) => ({ t, state: targetState(t) }))
    .sort(
      (a, b) =>
        TONE_ORDER[a.state.tone] - TONE_ORDER[b.state.tone] ||
        risk(b.t) - risk(a.t) ||
        targetName(a.t).localeCompare(targetName(b.t)),
    );
  const rows = all.slice(0, SHOWN);

  return (
    <Panel className="@container overflow-hidden">
      <PanelHeader
        title="Your targets"
        info="A target can be scanned only while every check holds: its ownership is verified, its project's signed Rules of Engagement are on file, the authorization window is open, traffic stays inside its scope, and a person approves each plan. The state says which check stops it; its ⓘ says why."
        actions={
          <Link to="/targets" className="text-xs text-fg-muted hover:text-fg hover:underline">
            {all.length > SHOWN ? `All ${fmt(all.length)} targets` : "All targets"}
          </Link>
        }
      />
      {pending ? (
        <TableSkeleton rows={3} cols={4} />
      ) : failed ? (
        <ErrorState message={(failed.error as Error).message} onRetry={() => void failed.refetch()} />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={Crosshair}
          title="No targets yet"
          description={current.length === 0 ? "Start with a project: targets are added to it." : "Targets are added to a project."}
          // The next step is one click away: a first project, or the one that waits for targets.
          action={
            current.length === 0 ? (
              can("projects:manage") ? (
                <Button asChild size="sm" variant="primary">
                  <Link to="/projects?new=1">
                    <Plus /> New project
                  </Link>
                </Button>
              ) : undefined
            ) : (
              <Button asChild size="sm">
                <Link to={only ? `/projects/${only.id}?tab=targets` : "/projects"}>
                  {only ? `Open ${only.name}` : "Open projects"}
                </Link>
              </Button>
            )
          }
          className="py-10"
        />
      ) : (
        <Table
          framed={false}
          aria-label="Your targets"
          // Narrow: the last run goes, and the state is said under the target's name.
          className="@max-xl:[&_tr>*:nth-child(3)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden"
        >
          <Thead>
            <Tr>
              <Th>Target</Th>
              <Th>Open findings</Th>
              <Th>Last run</Th>
              <Th>State</Th>
            </Tr>
          </Thead>
          <Tbody>
            {rows.map(({ t, state }) => {
              const open = total(t.open_findings);
              const run = runs.get(t.id);
              // Older than the scans on hand: the target's own latest run says it ran.
              const ranBefore =
                !run && !!t.last_scan_at && !!t.last_scan_status && hasRun({ status: t.last_scan_status, started_at: t.last_scan_at });
              return (
                <Tr key={t.id}>
                  <Td className="py-2.5 align-top">
                    <Link
                      to={targetPath(t.project_id, t.id)}
                      className="font-medium text-fg hover:underline [overflow-wrap:anywhere]"
                    >
                      {targetName(t)}
                    </Link>
                    {t.label && (
                      <span className="block max-w-[9rem] truncate font-mono text-2xs text-fg-subtle @xl:max-w-[16rem]" title={t.hostname}>
                        {t.hostname}
                      </span>
                    )}
                    <span className="mt-1 block @xl:hidden">
                      <TargetStateChip state={state} name={targetName(t)} />
                    </span>
                  </Td>
                  <Td className="py-2.5 align-top @xl:min-w-[10rem]">
                    <span className="block text-sm text-fg">
                      {open > 0
                        ? `${fmt(open)} open · ${severityWords(t.open_findings, ["critical", "high"]).split(", ").slice(0, 2).join(", ")}`
                        : run || ranBefore
                          ? "None open"
                          : "Not scanned yet"}
                    </span>
                    <SeverityBar counts={t.open_findings} className="mt-1.5" />
                  </Td>
                  <Td className="py-2.5 align-top text-xs whitespace-nowrap text-fg-muted">
                    {run ? runLabel(run, now) : ranBefore ? `Scan · ${shortDate(t.last_scan_at!, now)}` : "Never"}
                  </Td>
                  <Td className="py-2.5 align-top">
                    <TargetStateChip state={state} name={targetName(t)} />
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
