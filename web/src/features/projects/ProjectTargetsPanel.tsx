import { useQuery } from "@tanstack/react-query";
import { Crosshair, FileText } from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";

import {
  Button,
  Checkbox,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  PanelHeader,
  PanelToolbar,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { liveByTarget, useLiveScans } from "@/features/scans/liveScans";
import { AddTargetsDialog } from "@/features/targets/AddTargetsDialog";
import { OpenFindingsCell } from "@/features/targets/SeverityBar";
import { PendingLetters, VerifyWithLetterDialog } from "@/features/targets/SharedLetter";
import { TARGET_CELL } from "@/features/targets/TargetAddress";
import { TargetName } from "@/features/targets/TargetName";
import { RunStrip, TargetRunCell, TargetRunFoot } from "@/features/targets/TargetRuns";
import { countRuns, runFilterOf, type RunFilter } from "@/features/targets/runFilters";
import { TargetStateChip } from "@/features/targets/TargetStateChip";
import { TargetTypeLabel } from "@/features/targets/TargetTypeLabel";
import { dayTime, displayAddress } from "@/lib/format";
import { TARGET_TYPE } from "@/lib/labels";
import { cn } from "@/lib/cn";
import { targetPath } from "@/lib/nav";
import type { Project } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { usePagination } from "@/lib/usePagination";
import { projectTargetsQuery } from "./queries";

const TARGETS_PAGE_SIZE = 25;

/** The project's targets: each one's state, open findings and last run, and
 *  a letter to verify several at once. */
export function TargetsPanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const canManage = can("targets:manage");
  // Picking targets is for covering them with one authorization letter.
  const canSelect = can("targets:verify") && e.status !== "closed";
  const navigate = useNavigate();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [letterOpen, setLetterOpen] = useState(false);

  const targets = useQuery(projectTargetsQuery(e.id));
  const all = targets.data ?? [];
  // The sample project has one target, the practice target, and takes no other.
  const canAdd = canManage && e.status !== "closed" && !e.is_sample;
  // The runs under way, each by its target: shown in full while they work.
  const live = useLiveScans();
  const liveOf = useMemo(() => liveByTarget(live.data), [live.data]);
  const runOf = (t: TargetSummary) => runFilterOf(t.last_scan_status, liveOf.get(t.id));
  const counts = countRuns(all, runOf);
  // The strip above the table narrows it to the targets one of its counts holds.
  const [run, setRun] = useState<RunFilter | null>(null);
  // A count that has emptied (its run ended) narrows nothing any more.
  const narrowed = run && counts[run] > 0 ? run : null;
  const rows = narrowed ? all.filter((t) => runOf(t) === narrowed) : all;
  const paging = usePagination(rows, TARGETS_PAGE_SIZE);
  // A mobile app is analysed from its file: it has no gate to pass and no
  // ownership to verify, so it is left out of both counts.
  const network = all.filter((t) => t.type !== "mobile_app");
  const ready = network.filter((t) => t.actionable).length;

  const selectable = (t: TargetSummary) => t.type !== "mobile_app" && t.verification_status !== "verified";
  // Rows can change under a selection (verified, deleted); only live, selectable ones count.
  const chosen = all.filter((t) => selected.has(t.id) && selectable(t));
  const pageSelectable = paging.pageItems.filter(selectable);
  const pageChosen = pageSelectable.filter((t) => selected.has(t.id)).length;
  const headState =
    pageChosen === 0 ? false : pageChosen === pageSelectable.length ? true : ("indeterminate" as const);
  const toggle = (id: string, on: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  const togglePage = () =>
    setSelected((prev) => {
      const next = new Set(prev);
      for (const t of pageSelectable) {
        if (headState === true) next.delete(t.id);
        else next.add(t.id);
      }
      return next;
    });

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Assets"
        title="Targets"
        actions={
          <div className="flex items-center gap-2">
            {network.length > 0 && (
              // Left out on a phone, where it would push the panel's title off.
              <span className="hidden text-xs text-fg-muted tabular-nums sm:inline">
                {ready.toLocaleString()} of {network.length.toLocaleString()} ready to scan
              </span>
            )}
            {canAdd && <AddTargetsDialog project={e} />}
          </div>
        }
      />
      {targets.isPending ? (
        <TableSkeleton rows={3} cols={5} />
      ) : targets.isError ? (
        <ErrorState message={(targets.error as Error).message} onRetry={() => void targets.refetch()} />
      ) : all.length > 0 ? (
        <>
          <PendingLetters project={e} targets={all} />
          <RunStrip
            counts={counts}
            value={narrowed}
            onChange={(f) => {
              setRun(f);
              paging.setPage(1);
            }}
          />
          {chosen.length > 0 && (
            <PanelToolbar>
              <span className="text-sm text-fg tabular-nums">{chosen.length} selected</span>
              <Button size="sm" variant="primary" onClick={() => setLetterOpen(true)}>
                <FileText /> Verify with letter
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
                Clear
              </Button>
            </PanelToolbar>
          )}
          <Table
            // Spelled out, not computed: Tailwind only generates classes it can read in the source.
            // Narrower, in this order: Type (then said under the address instead),
            // Last run, Open findings.
            className={
              canSelect
                ? "@max-2xl:[&_tr>*:nth-child(3)]:hidden @max-xl:[&_tr>*:nth-child(5)]:hidden @max-lg:[&_tr>*:nth-child(4)]:hidden"
                : "@max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(3)]:hidden"
            }
            framed={false}
          >
            <Thead>
              <Tr>
                {canSelect && (
                  <Th className="w-8">
                    <Checkbox
                      checked={headState}
                      disabled={pageSelectable.length === 0}
                      onCheckedChange={togglePage}
                      aria-label="Select all unverified targets on this page"
                    />
                  </Th>
                )}
                <Th>Target</Th>
                <Th>Type</Th>
                <Th>Open findings</Th>
                <Th>Last run</Th>
                <Th className="text-right">State</Th>
              </Tr>
            </Thead>
            <Tbody>
              {paging.pageItems.map((t) => {
                const to = targetPath(e.id, t.id);
                const app = t.type === "mobile_app";
                const liveRun = liveOf.get(t.id);
                const running = liveRun?.status === "running";
                return (
                  <Fragment key={t.id}>
                    <Tr className={cn("cursor-pointer", running && "bg-accent-weak/50")} onClick={() => navigate(to)}>
                      {canSelect && (
                        <Td onClick={(ev) => ev.stopPropagation()}>
                          <Checkbox
                            checked={selected.has(t.id) && selectable(t)}
                            disabled={!selectable(t)}
                            onCheckedChange={(on) => toggle(t.id, on === true)}
                            aria-label={`Select ${t.label || displayAddress(t.base_url)}`}
                          />
                        </Td>
                      )}
                      <Td className={TARGET_CELL}>
                        <TargetName target={t} to={to} watch={t.watch}>
                          {/* The Type column folds in here when the table is narrow. */}
                          <div className="truncate text-xs text-fg-subtle @2xl:hidden">{TARGET_TYPE[t.type]}</div>
                        </TargetName>
                      </Td>
                      <Td>
                        <TargetTypeLabel type={t.type} />
                      </Td>
                      <Td>
                        <OpenFindingsCell
                          counts={t.open_findings}
                          empty={t.last_scan_at ? "None open" : app ? "Not analysed yet" : "Not scanned yet"}
                        />
                      </Td>
                      <Td className="whitespace-nowrap">
                        <TargetRunCell
                          status={t.last_scan_at ? t.last_scan_status : null}
                          live={liveRun}
                          note={t.last_scan_at ? dayTime(t.last_scan_at) : undefined}
                          label={app && t.last_scan_status === "completed" ? "Analysed" : undefined}
                          empty={<span className="text-xs text-fg-subtle">Never</span>}
                        />
                      </Td>
                      <Td className="text-right whitespace-nowrap">
                        <TargetStateChip target={t} />
                      </Td>
                    </Tr>
                    {running && <TargetRunFoot live={liveRun!} columns={canSelect ? 6 : 5} />}
                  </Fragment>
                );
              })}
            </Tbody>
          </Table>
          <Pagination {...paging} />
          <VerifyWithLetterDialog
            project={e}
            targets={chosen}
            open={letterOpen}
            onOpenChange={setLetterOpen}
            onDone={() => {
              setLetterOpen(false);
              setSelected(new Set());
            }}
          />
        </>
      ) : (
        <EmptyState
          icon={Crosshair}
          title="No targets yet"
          description="Add the IPs and hosts in scope, then prove you're authorized to test them."
          action={canAdd ? <AddTargetsDialog project={e} /> : undefined}
        />
      )}
    </Panel>
  );
}
