import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { ArrowLeft, ListChecks, MoreHorizontal, Plus, ShieldAlert, Trash2 } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, Navigate, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  ErrorState,
  LoadingState,
  Panel,
  PanelHeader,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { EarlierApkBuilds } from "@/features/apk/ApkBuildsPanel";
import { AuditTimeline } from "@/features/audit/AuditTimeline";
import { useAuth } from "@/features/auth/useAuth";
import { FindingsPanel } from "@/features/findings/FindingsPanel";
import { FlowsPanel } from "@/features/flows/FlowsPanel";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { CoveragePanel } from "@/features/methodology/CoveragePanel";
import { PentestPanel } from "@/features/pentests/PentestPanel";
import { scanPollInterval } from "@/features/scans/queue";
import { RunScanDialog } from "@/features/scans/RunScanDialog";
import { ScansPanel } from "@/features/scans/ScansPanel";
import { SpecCatalogDialog } from "@/features/specs/SpecCatalogDialog";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { displayAddress, windowPhase } from "@/lib/format";
import { TARGET_TYPE } from "@/lib/labels";
import type { FindingRow, Flow, Project, ScanRow, SpecDocument } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { DeleteTargetDialog } from "./DeleteTargetDialog";
import { EditionLock } from "@/features/licensing/EditionLock";
import { SchedulesPanel } from "./SchedulesPanel";
import { TargetAuthPanel } from "./TargetAuthPanel";
import { TargetOverview, type TargetTab } from "./TargetOverview";
import { TargetScanSettingsPanel } from "./TargetScanSettingsPanel";
import { TargetStateChip } from "./TargetStateChip";
import { TargetVerificationPanel } from "./TargetVerificationPanel";
import { isOpen, shortDate } from "./targetOverview";

// Approved and not finished: the list is followed until each ends.
const LIVE = new Set(["approved", "queued", "running"]);

/** One target's workspace, in tabs: what it found and what to do next
 *  (Overview), its findings, its runs (pentest, scans, schedules), what was
 *  tested (Coverage), how it is verified and scanned (Settings), and its audit
 *  trail (Activity). The tab is in the URL (?tab=…), so it can be linked to. */
export function TargetPage() {
  const { projectId = "", targetId = "" } = useParams();
  const [params] = useSearchParams();
  const attack = params.get("scan") === "attack";
  const { can } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [state, setState] = useQueryState({ tab: "overview" });
  const [deleting, setDeleting] = useState(false);

  const query = useQuery({
    queryKey: ["target", targetId],
    queryFn: () => api.get<TargetRow>(`/targets/${targetId}`),
  });
  const t = query.data;
  const app = t?.type === "mobile_app";
  // The page's own reads, shared (by key) with the panels that read the same:
  // the tabs count from them, and the Overview is made of them.
  const findings = useQuery({
    queryKey: ["target", targetId, "findings"],
    queryFn: () => api.get<FindingRow[]>(`/targets/${targetId}/findings`),
    enabled: can("findings:read"),
  });
  const scans = useQuery({
    queryKey: ["target", targetId, "scans", "page"],
    queryFn: () => api.getPage<ScanRow>(`/targets/${targetId}/scans`),
    // A mobile app has builds, not scans.
    enabled: !!t && !app && can("targets:read"),
    // Follow a run to its end, and a plan to its approval.
    refetchInterval: (q) => scanPollInterval(q.state.data?.items),
  });
  const project = useQuery({
    queryKey: ["project", t?.project_id],
    queryFn: () => api.get<Project>(`/projects/${t!.project_id}`),
    enabled: !!t && !app && can("projects:read"),
  });

  // When the last live run ends, what it found and tested belongs on the page.
  const live = (scans.data?.items ?? []).filter((s) => LIVE.has(s.status)).length;
  const hadLive = useRef(false);
  useEffect(() => {
    if (hadLive.current && live === 0) {
      qc.invalidateQueries({ queryKey: ["target", targetId, "findings"] });
      qc.invalidateQueries({ queryKey: ["methodology", targetId] });
      qc.invalidateQueries({ queryKey: ["pentests", targetId] });
    }
    hadLive.current = live > 0;
  }, [live, qc, targetId]);

  if (query.isPending) {
    return (
      <PageBody>
        <LoadingState label="Loading target" />
      </PageBody>
    );
  }
  if (query.isError || !t) {
    return (
      <PageBody>
        <ErrorState
          title="Target not found"
          message={(query.error as ApiError | null)?.message}
          onRetry={() => void query.refetch()}
        />
        <div className="mt-4 text-center">
          <Button asChild variant="secondary" size="sm">
            <Link to={projectId ? `/projects/${projectId}` : "/targets"}>Back</Link>
          </Button>
        </div>
      </PageBody>
    );
  }

  // A link that names the wrong project still lands on the right page.
  if (t.project_id !== projectId) {
    return <Navigate to={`/projects/${t.project_id}/targets/${t.id}`} replace />;
  }
  // A mobile app is a file that was analysed, not an address: it has builds
  // where another target has scans, and no gate, ownership check or login.
  // A network range has hosts, not an application: it passes the gate and is
  // verified like another target, but has no login, catalog or web settings.
  const range = t.type === "network_range";
  const web = !app && !range;

  // Which tabs this target has, for this user.
  const shown: TargetTab[] = [
    "overview",
    ...(can("findings:read") ? (["findings"] as const) : []),
    ...(!app && can("targets:read") ? (["runs"] as const) : []),
    ...(web && can("targets:read") ? (["coverage"] as const) : []),
    ...(!app && can("targets:read") ? (["settings"] as const) : []),
    ...(can("audit:read") ? (["activity"] as const) : []),
  ];
  const tab = oneOf<TargetTab>(state.tab, shown, "overview");
  const open = findings.data?.filter(isOpen).length;
  const runs = scans.data?.total;
  const canDelete = can("targets:manage");

  const address = displayAddress(t.base_url);
  const name = t.label || t.hostname;
  const windowText = !app && project.data ? windowWords(project.data) : null;

  return (
    <Tabs value={tab} onValueChange={(v) => setState({ tab: v })}>
      {/* Header */}
      <div className="border-b border-border bg-surface px-4 pt-4 sm:px-6">
        <Link
          to={`/projects/${t.project_id}`}
          className="inline-flex items-center gap-1.5 text-xs text-fg-muted hover:text-fg"
        >
          <ArrowLeft className="size-3.5" /> {t.project_name}
        </Link>
        <div className="mt-2 flex flex-wrap items-start justify-between gap-x-4 gap-y-3 pb-3">
          <div className="min-w-0">
            {/* A label reads as prose; a bare address reads as code. */}
            <h1
              className={cn(
                "truncate text-2xl font-semibold tracking-[-0.02em] text-fg",
                !t.label && "font-mono text-xl",
              )}
            >
              {name}
            </h1>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1.5 text-sm text-fg-muted">
              {address !== name && <span className="font-mono text-xs [overflow-wrap:anywhere]">{address}</span>}
              <TargetStateChip target={t} info />
              <span>{TARGET_TYPE[t.type]}</span>
              {windowText && <span aria-hidden>·</span>}
              {windowText && <span>{windowText}</span>}
              {t.scan_settings?.accept_invalid_certificate && (
                <Badge tone="danger" title="Scan settings: this target's certificate is accepted without verification">
                  <ShieldAlert /> Certificate not verified
                </Badge>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2">
            {canDelete && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="icon" aria-label="More actions">
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent>
                  <DropdownMenuItem destructive onSelect={() => setDeleting(true)}>
                    <Trash2 /> Delete target…
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            )}
            {t.actionable && can("scans:run") && (
              <RunScanDialog
                target={t}
                // From an app's analysis: "attack this backend" (ApkEndpoints).
                attack={attack}
                trigger={
                  <DialogPrimitive.Trigger asChild>
                    <Button variant="primary">
                      <Plus /> New scan
                    </Button>
                  </DialogPrimitive.Trigger>
                }
              />
            )}
          </div>
        </div>
        <TabsList aria-label="Target sections">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          {shown.includes("findings") && (
            <TabsTrigger
              value="findings"
              aria-label={open === undefined ? undefined : `Findings, ${open.toLocaleString()} open`}
            >
              Findings
              <TabCount n={open} />
            </TabsTrigger>
          )}
          {shown.includes("runs") && (
            <TabsTrigger value="runs" aria-label={runs === undefined ? undefined : `Runs, ${runs.toLocaleString()}`}>
              Runs
              <TabCount n={runs} />
            </TabsTrigger>
          )}
          {shown.includes("coverage") && <TabsTrigger value="coverage">Coverage</TabsTrigger>}
          {shown.includes("settings") && <TabsTrigger value="settings">Settings</TabsTrigger>}
          {shown.includes("activity") && <TabsTrigger value="activity">Activity</TabsTrigger>}
        </TabsList>
      </div>

      {/* Only the open tab is mounted, so only it asks the API for anything. */}
      <TabsContent value="overview">
        <TargetOverview
          target={t}
          data={{
            findings: findings.data ?? [],
            findingsPending: findings.isPending,
            scans: scans.data?.items ?? [],
            runs: runs ?? 0,
            scansPending: !app && scans.isPending,
            project: project.data ?? null,
          }}
        />
      </TabsContent>

      {shown.includes("findings") && (
        <TabsContent value="findings">
          <PageBody>
            <FindingsPanel targetId={t.id} app={app} />
          </PageBody>
        </TabsContent>
      )}

      {/* What was run against it: a pentest's rounds, scans, schedules. */}
      {shown.includes("runs") && (
        <TabsContent value="runs">
          <PageBody className="space-y-5">
            {!range && <PentestPanel target={t} />}
            <ScansPanel targetId={t.id} />
            <SchedulesPanel targetId={t.id} range={range} />
            {!range && <EarlierApkBuilds key={t.id} target={t} />}
          </PageBody>
        </TabsContent>
      )}

      {/* What was tested, beside what was found. Not kept for an app or a range. */}
      {shown.includes("coverage") && (
        <TabsContent value="coverage">
          <PageBody>
            <CoveragePanel target={t} />
          </PageBody>
        </TabsContent>
      )}

      {/* Whether it may be tested and how: ownership, the login, the scan
          settings, the catalog and the flows a scan goes by. */}
      {shown.includes("settings") && (
        <TabsContent value="settings">
          <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-2">
            <div className="min-w-0 space-y-5">
              <TargetVerificationPanel target={t} />
              {!range && can("targets:manage") && <TargetAuthPanel target={t} />}
            </div>
            <div className="min-w-0 space-y-5">
              <TargetScanSettingsPanel target={t} />
              {!range && can("scans:run") && <CatalogPanel target={t} />}
              {!range && <FlowsSlot target={t} />}
            </div>
          </PageBody>
        </TabsContent>
      )}

      {shown.includes("activity") && (
        <TabsContent value="activity">
          <PageBody>
            <ActivityPanel targetId={t.id} />
          </PageBody>
        </TabsContent>
      )}

      {canDelete && (
        <DeleteTargetDialog
          target={t}
          open={deleting}
          onOpenChange={setDeleting}
          onDeleted={() => navigate(`/projects/${t.project_id}`)}
        />
      )}
    </Tabs>
  );
}

/** A tab's count, as the kit's TabsTrigger shows one, with thousands separated. */
function TabCount({ n }: { n: number | undefined }) {
  return n === undefined ? null : (
    <span className="font-mono text-2xs text-fg-subtle tabular-nums">{n.toLocaleString()}</span>
  );
}

/** "window closes Dec 13": the project's authorization window, beside the state. */
function windowWords(p: Project): string | null {
  if (p.status === "closed") return null;
  const w = windowPhase(p.window_start, p.window_end);
  if (w.phase === "open") return `window closes ${shortDate(p.window_end)}`;
  if (w.phase === "upcoming") return `window opens ${shortDate(p.window_start)}`;
  return `window closed ${shortDate(p.window_end)}`;
}

/** A panel that stands in for a feature this edition lacks: its name, and one line. */
function LockedPanel({ eyebrow, title, children }: { eyebrow: string; title: string; children: ReactNode }) {
  return (
    <Panel>
      <PanelHeader eyebrow={eyebrow} title={title} />
      <div className="px-3.5 py-3">{children}</div>
    </Panel>
  );
}

function CatalogPanel({ target: t }: { target: TargetRow }) {
  const [open, setOpen] = useState(false);
  // A catalog already built stays readable whatever the edition.
  const locked = !!useEntitlements().needs("focus");
  const specs = useQuery({
    queryKey: ["specs", t.id],
    queryFn: () => api.get<SpecDocument[]>(`/targets/${t.id}/specs`),
  });
  const approved = (specs.data ?? []).reduce((n, s) => n + s.approved_count, 0);
  const built = (specs.data?.length ?? 0) > 0;
  if (locked && specs.isSuccess && !built) {
    return (
      <LockedPanel eyebrow="Focus scans" title="Function catalog">
        <EditionLock feature="focus" name="Function catalogs" plural />
      </LockedPanel>
    );
  }
  return (
    <Panel>
      <PanelHeader eyebrow="Focus scans" title="Function catalog" />
      <div className="space-y-2 px-3.5 py-3">
        <div className="flex items-center justify-between gap-3">
          <p className="text-xs text-fg-subtle">
            {specs.isPending
              ? "Loading…"
              : built
                ? `${approved.toLocaleString()} approved · ${specs.data!.length} spec${specs.data!.length !== 1 ? "s" : ""}`
                : "Ingest a spec to scope a Focus scan."}
          </p>
          <Button size="sm" variant="secondary" disabled={!built && locked} onClick={() => setOpen(true)}>
            <ListChecks /> {built ? "Manage catalog" : "Build catalog"}
          </Button>
        </div>
        {locked && <EditionLock feature="focus" name="Focus scans" plural />}
      </div>
      <SpecCatalogDialog target={t} open={open} onOpenChange={setOpen} />
    </Panel>
  );
}

/** The flows panel, or — where the edition has no destructive testing and no
 *  flow was recorded — one line saying so. Walking and testing a flow are
 *  destructive scans. */
function FlowsSlot({ target }: { target: TargetRow }) {
  const locked = !!useEntitlements().needs("scan.destructive");
  // The panel's own read, by its key: asked here only to know whether any was kept.
  const flows = useQuery({
    queryKey: ["flows", target.id],
    queryFn: () => api.get<Flow[]>(`/targets/${target.id}/flows`),
    enabled: locked,
  });
  if (!locked) return <FlowsPanel target={target} />;
  if (flows.isPending) return <Skeleton className="h-20 w-full" />;
  if ((flows.data ?? []).length === 0) {
    return (
      <LockedPanel eyebrow="Business logic" title="Flows">
        <EditionLock feature="scan.destructive" name="Flows" plural />
      </LockedPanel>
    );
  }
  return <FlowsPanel target={target} />;
}

function ActivityPanel({ targetId }: { targetId: string }) {
  return (
    <Panel className="overflow-hidden">
      <PanelHeader eyebrow="Audit" title="Activity" />
      <AuditTimeline targetId={targetId} />
    </Panel>
  );
}
