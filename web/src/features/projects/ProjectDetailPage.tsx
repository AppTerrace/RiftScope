import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Building2,
  CalendarRange,
  CircleCheck,
  FileText,
  Flag,
  MoreHorizontal,
  SquarePen,
  Trash2,
  UserRound,
  type LucideIcon,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  ErrorState,
  LoadingState,
  Panel,
  PanelBody,
  PanelHeader,
  SeverityBadge,
  StatusDot,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { ASK_URL } from "@/features/ask/ask";
import { AskPanel } from "@/features/ask/AskPanel";
import { ASSETS_URL } from "@/features/assets/assets";
import { AssetsPanel } from "@/features/assets/AssetsPanel";
import { useAuth } from "@/features/auth/useAuth";
import { DeleteProjectDialog } from "@/features/projects/DeleteProjectDialog";
import { ReportsPanel } from "@/features/reports/ReportsPanel";
import { RetestRoundsPanel } from "@/features/retests/RetestRoundsPanel";
import { scanPollInterval } from "@/features/scans/queue";
import { total } from "@/features/targets/severity";
import { api, ApiError } from "@/lib/api";
import { SampleBadge } from "@/features/sample/SampleBadge";
import { useRemoveSample } from "@/features/sample/useSample";
import { dayDate, dayTimeIn, utcTime } from "@/lib/format";
import { CRITICALITY, PROJECT_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { ComplianceFramework, Project } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { RestrictedBadge } from "./RestrictedBadge";
import { outsideRecord } from "./authorization";
import { HaltBanner, HaltButton } from "./ProjectHalt";
import { EditDetailsDialog } from "./EditDetailsDialog";
import { ProjectFindingsPanel } from "./ProjectFindingsPanel";
import { ActivateButton, BeforeFirstScanPanel, ToActivatePanel } from "./ProjectReadiness";
import { ProjectRunsPanel } from "./ProjectRunsPanel";
import { ProjectSettingsTab } from "./ProjectSettings";
import { TargetsPanel } from "./ProjectTargetsPanel";
import {
  invalidateProject,
  projectReportsQuery,
  projectScansQuery,
  projectTargetsQuery,
} from "./queries";
import { NETWORK_GRANTS, roeMissingWords, roeParts, windowLine, windowState, type NetworkGrant } from "./readiness";

// The page's tabs: what the project is and what it waits for (Overview), its
// own targets, everything its runs found (Assets), findings, retest rounds,
// runs and reports, questions about it answered from its records (Ask), and
// how it is set up. The open one is in the URL.
type Tab = "overview" | "targets" | "assets" | "findings" | "retests" | "runs" | "reports" | "ask" | "settings";

/** Where the project belongs and when, in the header: a fact per chip. */
function HeaderChip({ icon: Icon, title, children }: { icon: LucideIcon; title?: string; children: ReactNode }) {
  return (
    <span
      title={title}
      className="inline-flex h-7 max-w-full min-w-0 items-center gap-1.5 rounded-[var(--radius-md)] border border-border px-2 text-xs text-fg"
    >
      <Icon className="size-3.5 shrink-0 text-fg-muted" aria-hidden />
      <span className="truncate">{children}</span>
    </span>
  );
}

export function ProjectDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const canManage = can("projects:manage");
  const canDelete = can("projects:delete");
  const canTargets = can("targets:read");
  const canFindings = can("findings:read");
  const canReports = can("reports:read");
  const navigate = useNavigate();
  const now = useNow(false);

  // The Assets tab keeps its search, filters and sort in the URL too: they
  // are this page's to clear when another tab opens.
  const [params, setParams] = useQueryState({ tab: "overview", record: "", ...ASSETS_URL, ...ASK_URL });
  // The dialog a More actions item (or the Details panel) opened.
  const [dialog, setDialog] = useState<"edit" | "close" | "delete" | null>(null);

  const eng = useQuery({
    queryKey: ["project", id],
    queryFn: () => api.get<Project>(`/projects/${id}`),
  });
  // The page's own reads, shared (by key) with the panels that list the same:
  // the tabs count from them.
  const targets = useQuery({ ...projectTargetsQuery(id), enabled: canTargets });
  const scans = useQuery({
    ...projectScansQuery(id),
    enabled: canTargets,
    // Follow a run to its end, and a plan to its approval.
    refetchInterval: (q) => scanPollInterval(q.state.data?.items),
  });
  const reports = useQuery({ ...projectReportsQuery(id), enabled: canReports });
  const removeSample = useRemoveSample(() => navigate("/projects"));

  if (eng.isPending) {
    return (
      <PageBody>
        <LoadingState label="Loading project" />
      </PageBody>
    );
  }
  if (eng.isError) {
    const missing = (eng.error as ApiError).status === 404;
    return (
      <PageBody>
        <ErrorState
          title={missing ? "Project not found" : "Couldn't load the project"}
          message={missing ? undefined : (eng.error as ApiError).message}
          onRetry={missing ? undefined : () => void eng.refetch()}
        />
        <div className="mt-4 text-center">
          <Button asChild variant="secondary" size="sm">
            <Link to="/projects">Back to projects</Link>
          </Button>
        </div>
      </PageBody>
    );
  }

  const e = eng.data;
  const st = PROJECT_STATUS[e.status];
  // The sample project is as the system made it: not edited, not closed, not
  // reported on; removed when it has served.
  const sample = !!e.is_sample;
  const editable = canManage && e.status !== "closed" && !sample;
  const canClose = editable;

  const shown: Tab[] = [
    "overview",
    ...(canTargets ? (["targets", "assets"] as const) : []),
    ...(canFindings ? (["findings", "retests"] as const) : []),
    ...(canTargets ? (["runs"] as const) : []),
    ...(canReports && !sample ? (["reports"] as const) : []),
    // For whoever may have a model read a record.
    ...(can("ai:propose") ? (["ask"] as const) : []),
    // Its settings are the scope that keeps it to the practice target: fixed.
    ...(sample ? [] : (["settings"] as const)),
  ];
  const tab = oneOf<Tab>(params.tab, shown, "overview");
  const targetRows = targets.data;
  const openFindings = targetRows?.reduce((n, t) => n + total(t.open_findings), 0);
  const runs = scans.data?.total;
  // Grants the Overview asked Settings to record.
  const record = params.record
    .split(",")
    .filter((g): g is NetworkGrant => (NETWORK_GRANTS as string[]).includes(g));
  // Until a target has been scanned, the Overview says what the first scan needs.
  const beforeFirstScan = e.status !== "closed" && !!targetRows && !targetRows.some((t) => t.last_scan_at);

  return (
    <Tabs value={tab} onValueChange={(v) => setParams({ ...ASSETS_URL, ...ASK_URL, tab: v, record: "" })}>
      {/* Header */}
      <div className="border-b border-border bg-surface px-4 pt-5 sm:px-6">
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3 pb-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <h1 className="text-xl font-semibold tracking-[-0.015em] text-fg">{e.name}</h1>
              {sample && <SampleBadge />}
              {e.restricted && <RestrictedBadge />}
              <StatusDot tone={st.tone} label={st.label} pulse={e.status === "active" && e.window_open} />
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              <HeaderChip icon={Building2}>{e.organization_name}</HeaderChip>
              <HeaderChip icon={CalendarRange} 
                title={`${dayTimeIn(e.window_start, e.timezone)} – ${dayTimeIn(e.window_end, e.timezone)}`}
              >
                {windowLine(e, now)}
              </HeaderChip>
              {e.pic && <HeaderChip icon={UserRound}>Person in charge: {e.pic}</HeaderChip>}
            </div>
          </div>
          {sample && canManage && can("targets:manage") && (
            <Button size="sm" loading={removeSample.isPending} onClick={() => removeSample.mutate()}>
              <Trash2 /> Remove the sample
            </Button>
          )}
          {!sample && (editable || canDelete || can("scans:run")) && (
            <div className="flex items-center gap-2">
              <HaltButton project={e} />
              {(editable || canDelete) && (
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button size="icon" aria-label="More actions">
                      <MoreHorizontal />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    {editable && (
                      <DropdownMenuItem onSelect={() => setDialog("edit")}>
                        <SquarePen /> Edit details…
                      </DropdownMenuItem>
                    )}
                    {canClose && (
                      <DropdownMenuItem onSelect={() => setDialog("close")}>
                        <Flag /> Close project…
                      </DropdownMenuItem>
                    )}
                    {editable && canDelete && <DropdownMenuSeparator />}
                    {canDelete && (
                      <DropdownMenuItem destructive onSelect={() => setDialog("delete")}>
                        <Trash2 /> Delete project…
                      </DropdownMenuItem>
                    )}
                  </DropdownMenuContent>
                </DropdownMenu>
              )}
              {canManage && e.status === "draft" && <ActivateButton project={e} />}
            </div>
          )}
        </div>
        <TabsList aria-label="Project sections">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          {shown.includes("targets") && (
            <TabsTrigger value="targets" count={targetRows?.length}>
              Targets
            </TabsTrigger>
          )}
          {shown.includes("assets") && <TabsTrigger value="assets">Assets</TabsTrigger>}
          {shown.includes("findings") && (
            <TabsTrigger
              value="findings"
              count={openFindings}
              aria-label={openFindings === undefined ? undefined : `Findings, ${openFindings.toLocaleString()} open`}
            >
              Findings
            </TabsTrigger>
          )}
          {shown.includes("retests") && <TabsTrigger value="retests">Retests</TabsTrigger>}
          {shown.includes("runs") && (
            <TabsTrigger
              value="runs"
              count={runs}
              aria-label={runs === undefined ? undefined : `Runs, ${runs.toLocaleString()}`}
            >
              Runs
            </TabsTrigger>
          )}
          {shown.includes("reports") && (
            <TabsTrigger value="reports" count={reports.data?.length}>
              Reports
            </TabsTrigger>
          )}
          {shown.includes("ask") && <TabsTrigger value="ask">Ask</TabsTrigger>}
          {shown.includes("settings") && <TabsTrigger value="settings">Settings</TabsTrigger>}
        </TabsList>
      </div>
      <HaltBanner project={e} />

      {/* Only the open tab is mounted, so only it asks the API for anything more. */}
      <TabsContent value="overview">
        <PageBody className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[minmax(0,1fr)_360px] xl:grid-cols-[minmax(0,1fr)_380px]">
          <div className="min-w-0 space-y-5">
            {e.status === "draft" && <ToActivatePanel project={e} />}
            {canTargets && beforeFirstScan && (
              <BeforeFirstScanPanel
                project={e}
                targets={targetRows ?? []}
                onRecord={(grants) => setParams({ tab: "settings", record: grants.join(",") })}
                onShowTargets={() => setParams({ tab: "targets" })}
              />
            )}
            {/* What's in scope, then the deliverables reporting on it. A draft
                is about getting there: its lists are under their tabs. */}
            {e.status !== "draft" && canTargets && <TargetsPanel project={e} />}
            {e.status !== "draft" && canReports && !sample && <ReportsPanel projectId={e.id} />}
          </div>
          <div className="min-w-0 space-y-5">
            <DetailsPanel project={e} now={now} onEdit={editable ? () => setDialog("edit") : undefined} />
            {sample ? (
              <PracticePanel />
            ) : (
              e.status !== "draft" && (
                <RoeStatusPanel
                  project={e}
                  outside={outsideRecord(e.authorization, targetRows ?? []).length}
                  onSettings={editable ? () => setParams({ tab: "settings" }) : undefined}
                />
              )
            )}
          </div>
        </PageBody>
      </TabsContent>

      {shown.includes("targets") && (
        <TabsContent value="targets">
          <PageBody>
            <TargetsPanel project={e} />
          </PageBody>
        </TabsContent>
      )}
      {shown.includes("assets") && (
        <TabsContent value="assets">
          <PageBody>
            <AssetsPanel projectId={e.id} />
          </PageBody>
        </TabsContent>
      )}
      {shown.includes("findings") && (
        <TabsContent value="findings">
          <PageBody>
            <ProjectFindingsPanel projectId={e.id} />
          </PageBody>
        </TabsContent>
      )}
      {shown.includes("retests") && (
        <TabsContent value="retests">
          <PageBody>
            <RetestRoundsPanel projectId={e.id} />
          </PageBody>
        </TabsContent>
      )}
      {shown.includes("runs") && (
        <TabsContent value="runs">
          <PageBody>
            <ProjectRunsPanel projectId={e.id} />
          </PageBody>
        </TabsContent>
      )}
      {shown.includes("reports") && (
        <TabsContent value="reports">
          <PageBody>
            <ReportsPanel projectId={e.id} />
          </PageBody>
        </TabsContent>
      )}
      {/* A question about the project, answered from its stored records. */}
      {shown.includes("ask") && (
        <TabsContent value="ask">
          <PageBody>
            <AskPanel projectId={e.id} />
          </PageBody>
        </TabsContent>
      )}
      {shown.includes("settings") && (
        <TabsContent value="settings">
          <ProjectSettingsTab project={e} record={record} onRecordDone={() => setParams({ record: "" })} />
        </TabsContent>
      )}

      {editable && (
        <EditDetailsDialog
          project={e}
          scans={scans.data?.items ?? []}
          open={dialog === "edit"}
          onOpenChange={(o) => setDialog(o ? "edit" : null)}
        />
      )}
      {canClose && (
        <CloseProjectDialog project={e} open={dialog === "close"} onOpenChange={(o) => setDialog(o ? "close" : null)} />
      )}
      {canDelete && !sample && (
        <DeleteProjectDialog
          project={e}
          open={dialog === "delete"}
          onOpenChange={(o) => setDialog(o ? "delete" : null)}
          onDeleted={() => navigate("/projects")}
        />
      )}
    </Tabs>
  );
}

/** The project's facts at a glance: what it is, its window and how that
 *  stands, and in a line each what it allows a scan to do and the frameworks
 *  it is held to. A Lead or Admin edits the details here. */
function DetailsPanel({ project: e, now, onEdit }: { project: Project; now: number; onEdit?: () => void }) {
  const catalog = useQuery({
    queryKey: ["compliance-frameworks"],
    queryFn: () => api.get<ComplianceFramework[]>("/system/compliance-frameworks"),
    staleTime: Infinity,
  });
  const allowed = [
    e.allow_destructive && "Destructive tests",
    e.allow_private_ips && "Private addresses",
    e.allow_port_scan && "Port scans",
  ].filter((x): x is string => !!x);
  const frameworks = (catalog.data ?? [])
    .filter((f) => e.compliance_frameworks.includes(f.key))
    .map((f) => f.short);
  const state = windowState(e, now);
  return (
    <Panel>
      <PanelHeader
        title="Details"
        actions={
          onEdit && (
            <Button size="sm" onClick={onEdit}>
              <SquarePen /> Edit details
            </Button>
          )
        }
      />
      {e.description && (
        <p className="border-b border-border px-3.5 py-2.5 text-sm whitespace-pre-line text-fg-muted [overflow-wrap:anywhere]">
          {e.description}
        </p>
      )}
      <dl className="divide-y divide-border text-sm">
        <Row label="Criticality">
          <SeverityBadge severity={CRITICALITY[e.criticality].severity} />
        </Row>
        {e.pic && (
          <Row label="Person in charge">
            <span className="block text-right text-xs text-fg [overflow-wrap:anywhere]">{e.pic}</span>
          </Row>
        )}
        <Row label="Window opens">
          <WindowMoment at={e.window_start} zone={e.timezone} />
        </Row>
        <Row label="Window closes">
          <WindowMoment at={e.window_end} zone={e.timezone} />
        </Row>
        <Row label="Window state">
          <Badge tone={state.tone}>{state.label}</Badge>
        </Row>
        <Row label="Allowed">
          <span className="text-right text-xs text-fg">
            {allowed.length ? allowed.join(" · ") : "Non-destructive, public addresses"}
          </span>
        </Row>
        <Row label="Frameworks">
          <span className="text-right text-xs text-fg">
            {frameworks.length ? frameworks.join(" · ") : `${e.compliance_frameworks.length}`}
          </span>
        </Row>
      </dl>
    </Panel>
  );
}

/** An end of the window on the project's own clock, the zone named, and the
 *  same moment in UTC under it: what the server compares against. */
function WindowMoment({ at, zone = "UTC" }: { at: string; zone?: string }) {
  const shown = dayTimeIn(at, zone);
  return (
    <span className="block text-right font-mono text-xs tabular-nums">
      <span className="block text-fg">{shown}</span>
      {!shown.endsWith(" UTC") && <span className="block text-fg-subtle">{utcTime(at)}</span>}
    </span>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
      <dt className="text-fg-muted">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

/** In the place of the Rules of Engagement on the sample project: what it
 *  is, in a line. How it is kept safe is behind the tip. */
function PracticePanel() {
  return (
    <Panel>
      <PanelHeader
        title="Practice target"
        info="A small application that is vulnerable on purpose and comes with this install, reachable only from inside it. The sample project scans it and nothing else, so it has no Rules of Engagement and no ownership proof. No report is made from it and it is not counted against the license."
      />
      <p className="px-3.5 py-3 text-sm text-fg-muted">No Rules of Engagement are needed. Nothing here is a client&rsquo;s.</p>
    </Panel>
  );
}

/** The Rules of Engagement at a glance: on file or not, who signed them, and
 *  what is missing. A Lead or Admin changes them under Settings. */
function RoeStatusPanel({
  project: e,
  outside,
  onSettings,
}: {
  project: Project;
  /** Targets the authorization on record does not cover. */
  outside: number;
  onSettings?: () => void;
}) {
  const missing = roeParts(e);
  const record = e.authorization ?? null;
  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Rules of Engagement"
        actions={
          record ? (
            <Badge tone="accent" mono>
              version {record.version}
            </Badge>
          ) : e.roe_document ? (
            <Badge tone="accent" mono>
              <CircleCheck /> on file
            </Badge>
          ) : (
            <Badge tone="outline" mono>
              required
            </Badge>
          )
        }
      />
      <PanelBody className="space-y-1.5 text-sm">
        {e.roe_document ? (
          <a
            href={`/api/documents/${e.roe_document.id}`}
            className="flex min-w-0 items-center gap-1.5 text-fg underline-offset-2 hover:underline"
          >
            <FileText className="size-3.5 shrink-0 text-fg-muted" />
            <span className="truncate">{e.roe_document.filename}</span>
          </a>
        ) : (
          <p className="text-fg-muted">Not uploaded</p>
        )}
        {e.roe_signed_by && (
          <p className="text-fg-muted">
            Signed by <span className="text-fg">{e.roe_signed_by}</span>
            {e.roe_signed_on && <> on {dayDate(e.roe_signed_on)}</>}
          </p>
        )}
        {missing.length > 0 && e.roe_document && (
          <p className="text-[var(--sev-medium)]">Missing: {roeMissingWords(e)}.</p>
        )}
        {outside > 0 && (
          <p className="text-[var(--sev-medium)]">
            {outside === 1 ? "1 target is" : `${outside} targets are`} not in the authorization on record.
          </p>
        )}
        {onSettings && (
          <button
            type="button"
            onClick={onSettings}
            className="text-xs font-medium text-accent-text underline-offset-2 hover:text-fg hover:underline"
          >
            {record ? "Amend in Settings" : "Change in Settings"}
          </button>
        )}
      </PanelBody>
    </Panel>
  );
}

/** The confirmation of "Close project", opened from the project's More actions. */
function CloseProjectDialog({
  project: e,
  open,
  onOpenChange,
}: {
  project: Project;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const qc = useQueryClient();
  const close = useMutation({
    mutationFn: () => api.post<Project>(`/projects/${e.id}/close`),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      onOpenChange(false);
      toast("Project closed", { tone: "success" });
    },
    onError: (err) => toast("Couldn't close the project", { tone: "error", description: (err as ApiError).message }),
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="Close project?"
        description="No further testing will be possible. This can't be reopened."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button size="sm" variant="danger" loading={close.isPending} onClick={() => close.mutate()}>
              Close project
            </Button>
          </>
        }
      >
        <p className="text-sm text-fg-muted">All targets drop out of scope immediately.</p>
      </DialogContent>
    </Dialog>
  );
}
