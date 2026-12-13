import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Dialog, DialogContent, StatusDot } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { scanPath } from "@/lib/nav";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS } from "@/lib/labels";
import type { Project, Scan } from "@/lib/types";
import type { ScanPageData } from "@/lib/types_scans";
import { PlanNotesSection, PlanSummary } from "./PlanSummary";
import { scanStatusLabel } from "./queue";
import { ResumeButton } from "./ResumeButton";
import { PlanAgainButton, PlanDecisionFooter, ScanActions } from "./ScanActions";
import { ScanChangeSummary } from "./ScanChangeSummary";
import { FoundSpecification, InputTestResults, PlannedInputTests, ScanInputs, SeenApi } from "./ScanInputs";
import {
  BlockedNotice,
  Coverage,
  EndedNotice,
  FocusScope,
  ImpactSent,
  IncompleteNotice,
  PartialNotice,
  PlanDetails,
  QueuedNotice,
  RequestLog,
  RunningNow,
  ScanFindings,
  ScanStats,
} from "./ScanParts";
import { endedEarly, hasRun, isLive, useLiveScan, useRequestLog } from "./scanRun";
import { ScanStages } from "./ScanStages";
import { fullDate, hostAndPort, requestNote } from "./scanWords";
import { SignInCodePrompt } from "./SignInCodePrompt";

/** The target a scan was run against, as a dialog names it: by its name,
 *  with a link to its page where the dialog is opened from elsewhere. */
export interface ScanDialogTarget {
  name: string;
  href?: string;
}

/** "Patient portal · 127.0.0.1:8101": the name a caller gave, or the one the
 *  scan read afresh carries, with the address and port beside it. */
function targetWords(scan: Partial<ScanPageData>, target?: ScanDialogTarget): { name: string; address: string } {
  const name = target?.name || scan.target_label || scan.target_hostname || "";
  const address = hostAndPort(scan.target_base_url) || scan.target_hostname || "";
  return { name, address: address && address !== name ? address : "" };
}

/** One scan: its plan, how the run went and what it found. A plan that
 *  waits for approval opens as its review — the summary first, the decision
 *  at the foot of the dialog. A scan has its own page as well (/scans/:id);
 *  the dialog links to it, and a finding opens on its own page, never as a
 *  second dialog on top of this one.
 *
 *  `target` names the target in the dialog's subtitle (the Scans page and
 *  the Approvals page pass it; a target's own page need not). Without it the
 *  scan's own target name and address are used. */
export function ScanDetailDialog({
  scan: initial,
  open,
  onOpenChange,
  target,
}: {
  scan: Scan | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  target?: ScanDialogTarget;
}) {
  const { can, user } = useAuth();
  // Keep the detail fresh (and live while running) from the id of the selected row.
  const live = useLiveScan<Scan>(initial?.id, initial, open && !!initial);
  const scan = live.data ?? initial;
  const review = scan?.status === "awaiting_approval";
  // A plan under review stops where the project's window closes: say when.
  const project = useQuery({
    queryKey: ["project", scan?.project_id],
    queryFn: () => api.get<Project>(`/projects/${scan!.project_id}`),
    enabled: open && review,
  });
  // The filter belongs to one scan; switching scans drops it.
  const [filterState, setFilterState] = useState<{ scanId: string; check: string } | null>(null);
  const checkFilter = filterState && filterState.scanId === scan?.id ? filterState.check : null;
  const setCheckFilter = (check: string | null) => setFilterState(check && scan ? { scanId: scan.id, check } : null);
  const requests = useRequestLog(scan, open);
  if (!scan) return null;

  const page = scan as Partial<ScanPageData>;
  const running = isLive(scan);
  const queued = scan.status === "queued";
  const st = SCAN_STATUS[scan.status];
  const ran = hasRun(scan);
  // The run as a sequence of stages: live from its progress, stored once it ends.
  const stages = (running ? scan.progress?.stages : scan.timeline) ?? [];
  const ended = endedEarly(scan);
  const sent = ran || running || ended;
  const incomplete = ran ? Object.values(scan.engines).filter((c) => c.failed).length : 0;
  const plan = scan.plan;
  const scopedEndpoints = plan.scoped_endpoints ?? [];
  const words = targetWords({ ...page, ...(initial as Partial<ScanPageData> | null) }, target);
  const targetName = words.name && (
    <span className="inline-flex flex-wrap items-baseline gap-x-1.5">
      {target?.href ? (
        <Link to={target.href} className="text-fg underline-offset-2 hover:underline">
          {words.name}
        </Link>
      ) : (
        <span className="text-fg">{words.name}</span>
      )}
      {words.address && <span className="font-mono text-xs text-fg-muted">{words.address}</span>}
    </span>
  );
  // A range's plan has no intensity: it is host discovery and its ports.
  const kind = (plan.test_classes ?? []).includes("host_discovery")
    ? SCAN_PROFILE[scan.profile].label
    : `${SCAN_PROFILE[scan.profile].label} · ${SCAN_INTENSITY[scan.intensity].label}`;
  const scheduled = plan.schedule && (
    <Badge tone="outline" mono title={`Created by the schedule “${plan.schedule.name}”`}>
      scheduled
    </Badge>
  );
  const asker =
    scan.requested_by === user?.id ? "you" : page.requested_by_name || (initial as Partial<ScanPageData> | null)?.requested_by_name;
  const note = requestNote(plan);

  if (review) {
    const asked = relativeTime(scan.created_at);
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent
          style={{ maxWidth: "48rem" }}
          title="Review scan plan"
          description={
            <span className="flex flex-col gap-1">
              <span className="flex flex-wrap items-center gap-x-1.5">
                {targetName}
                {targetName && <span aria-hidden>·</span>}
                <span>{kind}</span>
                <span aria-hidden>·</span>
                <span>
                  asked {asker ? `by ${asker} ` : ""}
                  {asked.charAt(0).toLowerCase() + asked.slice(1)}
                </span>
                {scheduled}
              </span>
              <StatusDot tone="pending" label="Nothing has been sent yet" />
            </span>
          }
          footer={
            can("scans:run") ? (
              <PlanDecisionFooter
                scan={scan}
                context={{
                  target: [words.name, words.address].filter(Boolean).join(" · "),
                  project: page.project_name,
                  windowEnd: project.data?.window_end,
                }}
              />
            ) : undefined
          }
        >
          <div className="space-y-4">
            {note && (
              <blockquote className="border-l-2 border-border-strong px-3 py-1 text-sm text-fg">
                <span className="block text-xs text-fg-muted">Note from {asker || "the person who asked"}</span>
                {note}
              </blockquote>
            )}
            <PlanSummary plan={plan} destructive={scan.destructive} windowEnd={project.data?.window_end} />
            {scopedEndpoints.length > 0 && (
              <div className="rounded-[var(--radius-md)] border border-border px-3 py-2">
                <FocusScope endpoints={scopedEndpoints} />
              </div>
            )}
            {((plan.input_tests?.forms?.length ?? 0) > 0 || (plan.input_tests?.left_out?.length ?? 0) > 0) && (
              // The planned tests draw their own top rule, for the plan block below; none is wanted here.
              <div className="overflow-hidden rounded-[var(--radius-md)] border border-border [&>div]:border-t-0">
                <PlannedInputTests plan={plan} />
              </div>
            )}
            <PlanNotesSection notes={plan.notes ?? []} />
            {scan.error && (
              <p className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 font-mono text-xs text-danger">
                {scan.error}
              </p>
            )}
          </div>
        </DialogContent>
      </Dialog>
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        style={{ maxWidth: "48rem" }}
        title="Scan detail"
        description={
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            {targetName}
            {targetName && <span aria-hidden>·</span>}
            <StatusDot tone={st.tone} label={scanStatusLabel(scan)} pulse={scan.status === "running"} />
            <span className="font-mono text-xs">· {kind}</span>
            {scheduled}
            <Link to={scanPath(scan.id)} className="text-xs text-fg underline underline-offset-2">
              Open the scan page
            </Link>
          </span>
        }
      >
        <div className="space-y-4">
          {(running || queued) && (
            <div className="flex justify-end">
              <ScanActions scan={scan} />
            </div>
          )}

          {/* What this run changed comes first: it is what a returning reader wants. */}
          {scan.status === "completed" && scan.summary && <ScanChangeSummary summary={scan.summary} />}

          {queued && <QueuedNotice scan={scan} />}
          {/* A run that ended early says so first: its numbers are not a clean result. */}
          {ended && <EndedNotice scan={scan} />}
          {incomplete > 0 && !scan.partial_reason && <IncompleteNotice count={incomplete} scanId={scan.id} />}

          {scan.status === "blocked" ? (
            <BlockedNotice reasons={scan.blocked_reasons} />
          ) : ran ? (
            <>
              {scan.partial_reason && !ended && <PartialNotice scan={scan} />}
              <ScanStats scan={scan} />
              <ImpactSent scan={scan} />
            </>
          ) : running ? (
            <>
              <SignInCodePrompt scan={scan} />
              <RunningNow
                progress={scan.progress}
                sent={Math.max(scan.progress?.sent ?? 0, requests.data?.rows.length ?? 0)}
              />
            </>
          ) : null}

          {/* The run itself: every stage, how it stands, how long it took. */}
          {stages.length > 0 && (
            <ScanStages
              // Its own key: the findings below are keyed by the scan too, and
              // two siblings with one key are drawn twice when the scan is re-read.
              key={`stages-${scan.id}`}
              stages={stages}
              live={running}
              engineRequests={running ? scan.progress?.requests : undefined}
              sent={running ? Math.max(scan.progress?.sent ?? 0, requests.data?.rows.length ?? 0) : undefined}
              selected={checkFilter}
              onSelect={setCheckFilter}
            />
          )}

          {ran && <ScanFindings key={scan.id} scan={scan} summary={scan.summary} />}
          {ran && <InputTestResults key={`input-tests-${scan.id}`} scan={scan} />}
          {ran && <FoundSpecification key={`found-spec-${scan.id}`} scan={scan} />}
          {ran && <SeenApi key={`seen-api-${scan.id}`} scan={scan} />}
          {ran && Object.keys(scan.engines).length > 0 && (
            <Coverage scan={scan} selected={checkFilter} onSelect={setCheckFilter} />
          )}
          {ran && <ScanInputs key={`inputs-${scan.id}`} scan={scan} />}
          {sent && (
            <RequestLog
              requests={requests.data?.rows}
              live={running}
              filter={checkFilter}
              onClearFilter={() => setCheckFilter(null)}
            />
          )}

          <PlanDetails scan={scan} />

          {scan.approved_at && (
            <p className="text-xs text-fg-muted">
              Approved {fullDate(scan.approved_at)}
              {page.approved_by_name ? ` by ${page.approved_by_name}` : ""}
              {scan.decision_note && ` — "${scan.decision_note}"`}
            </p>
          )}
          {scan.error && !ended && (
            <p className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 font-mono text-xs text-danger">
              {scan.error}
            </p>
          )}
          {ran && (
            <div className="flex justify-end gap-2">
              <ResumeButton scan={scan} />
              <PlanAgainButton scan={scan} />
            </div>
          )}

          <dl className="divide-y divide-border border-t border-border text-xs">
            <div className="flex justify-between py-1.5">
              <dt className="text-fg-muted">Started</dt>
              <dd className="font-mono text-fg-muted">{fullDate(scan.started_at)}</dd>
            </div>
            <div className="flex justify-between py-1.5">
              <dt className="text-fg-muted">Finished</dt>
              <dd className="font-mono text-fg-muted">{fullDate(scan.finished_at)}</dd>
            </div>
          </dl>
        </div>
      </DialogContent>
    </Dialog>
  );
}
