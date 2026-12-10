import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Braces,
  Building2,
  CalendarClock,
  FolderKanban,
  Globe,
  ListChecks,
  MoreHorizontal,
  Network,
  Pencil,
  Server,
  ShieldAlert,
  Smartphone,
  Sparkles,
  Trash2,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";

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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { SampleBadge } from "@/features/sample/SampleBadge";
import { AnalyseBuildButton, BuildUploadProvider, EarlierApkBuilds } from "@/features/apk/ApkBuildsPanel";
import { ASK_URL } from "@/features/ask/ask";
import { AskPanel } from "@/features/ask/AskPanel";
import { MAP_URL } from "@/features/assets/map";
import { MapPanel } from "@/features/assets/MapPanel";
import { AuditTimeline } from "@/features/audit/AuditTimeline";
import { useAuth } from "@/features/auth/useAuth";
import { DesignPanel } from "@/features/design/DesignPanel";
import { FindingsPanel } from "@/features/findings/FindingsPanel";
import { FlowsPanel } from "@/features/flows/FlowsPanel";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { CoveragePanel } from "@/features/methodology/CoveragePanel";
import { PentestPanel } from "@/features/pentests/PentestPanel";
import { RequestsPanel } from "@/features/requests/RequestsPanel";
import { scanPollInterval } from "@/features/scans/queue";
import { NewScanForTarget } from "@/features/scans/NewScan";
import { ScansPanel } from "@/features/scans/ScansPanel";
import { SpecCatalogDialog } from "@/features/specs/SpecCatalogDialog";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { displayAddress, windowPhase } from "@/lib/format";
import { TARGET_TYPE } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { FindingRow, Flow, Project, ScanRow, SpecDocument, TargetType } from "@/lib/types";
import type { AiProposal, TargetRow } from "@/lib/types_ext";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { DeleteTargetDialog } from "./DeleteTargetDialog";
import { EditTargetDialog } from "./EditTargetDialog";
import { EditionLock } from "@/features/licensing/EditionLock";
import { SchedulesPanel } from "./SchedulesPanel";
import { TargetAuthPanel } from "./TargetAuthPanel";
import { TargetOverview } from "./TargetOverview";
import { TargetScanSettingsPanel } from "./TargetScanSettingsPanel";
import { TargetStateChip } from "./TargetStateChip";
import { TargetVerificationPanel } from "./TargetVerificationPanel";
import { isOpen, shortDate, TAB_LABEL, type TargetTab } from "./targetOverview";

// Approved and not finished: the list is followed until each ends.
const LIVE = new Set(["approved", "queued", "running"]);

/** One target's workspace, in tabs: what it found and whether it can be
 *  tested now (Overview), its findings, its runs (pentest, scans, schedules),
 *  the requests they sent and held back (Requests), what was tested
 *  (Coverage), the target place by place (Map), questions about it answered
 *  from its project's records (Ask), how it is verified and scanned
 *  (Settings), and its audit trail (Activity). The tab is in the URL (?tab=…),
 *  so it can be
 *  linked to; on a phone the tabs are one picker. The shell's trail leads back
 *  to Targets; the header links to its project and the client. */
export function TargetPage() {
  const { targetId = "" } = useParams();
  const [params] = useSearchParams();
  const attack = params.get("scan") === "attack";
  const { can } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  // The Map tab keeps its filter in the URL too: this page clears it when
  // another tab opens.
  const [state, setState] = useQueryState({ tab: "overview", ...MAP_URL, ...ASK_URL });
  const [deleting, setDeleting] = useState(false);
  const [editing, setEditing] = useState(false);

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
  // Its project: the client, the window and the Rules of Engagement.
  const project = useQuery({
    queryKey: ["project", t?.project_id],
    queryFn: () => api.get<Project>(`/projects/${t!.project_id}`),
    enabled: !!t && can("projects:read"),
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
          title={(query.error as ApiError | null)?.status === 404 || !query.isError ? "Target not found" : "Couldn't open this target"}
          message={(query.error as ApiError | null)?.message}
          onRetry={() => void query.refetch()}
        />
        <div className="mt-4 text-center">
          <Button asChild variant="secondary" size="sm">
            <Link to="/targets">Back to Targets</Link>
          </Button>
        </div>
      </PageBody>
    );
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
    ...(!app && can("targets:read") ? (["runs", "requests"] as const) : []),
    ...(web && can("targets:read") ? (["coverage"] as const) : []),
    // Read like scans and their coverage, and it names findings.
    ...(can("targets:read") && can("findings:read") ? (["map"] as const) : []),
    ...(web && can("targets:read") ? (["design"] as const) : []),
    // For whoever may have a model read a record. After the tabs that show
    // the target, before the ones that set it up.
    ...(can("ai:propose") ? (["ask"] as const) : []),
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
  const client = project.data?.organization_name;

  const page = (
    <Tabs value={tab} onValueChange={(v) => setState({ ...MAP_URL, ...ASK_URL, tab: v })}>
      {/* Header */}
      <div className="border-b border-border bg-surface px-4 pt-4 sm:px-6">
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3 pb-3">
          <div className="min-w-0">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1.5">
              {/* A label reads as prose; a bare address reads as code. */}
              <h1
                className={cn(
                  "min-w-0 truncate text-2xl font-semibold tracking-[-0.02em] text-fg",
                  !t.label && "font-mono text-xl",
                )}
              >
                {name}
              </h1>
              {t.is_sample && <SampleBadge />}
              <TargetStateChip target={t} />
              {t.scan_settings?.accept_invalid_certificate && (
                <Badge tone="danger" title="Scan settings: this target's certificate is accepted without verification">
                  <ShieldAlert /> Certificate not verified
                </Badge>
              )}
            </div>
            <ul aria-label="About this target" className="mt-2 flex flex-wrap items-center gap-1.5">
              <HeaderChip icon={FolderKanban} to={`/projects/${t.project_id}`} label={`Project: ${t.project_name}`}>
                {t.project_name}
              </HeaderChip>
              {client && (
                <HeaderChip
                  icon={Building2}
                  to={`/projects?q=${encodeURIComponent(client)}`}
                  label={`Client: ${client}`}
                >
                  {client}
                </HeaderChip>
              )}
              <HeaderChip icon={TYPE_ICON[t.type] ?? Globe}>
                {TARGET_TYPE[t.type]}
                {address !== name && (
                  <>
                    {" · "}
                    <span className="font-mono [overflow-wrap:anywhere]">{address}</span>
                  </>
                )}
              </HeaderChip>
              {windowText && <HeaderChip icon={CalendarClock}>{windowText}</HeaderChip>}
            </ul>
          </div>
          <div className="flex items-center gap-2">
            {app && <AnalyseBuildButton target={t} />}
            {canDelete && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="icon" aria-label="More actions">
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent>
                  <DropdownMenuItem onSelect={() => setEditing(true)}>
                    <Pencil /> Edit…
                  </DropdownMenuItem>
                  <DropdownMenuItem destructive onSelect={() => setDeleting(true)}>
                    <Trash2 /> Delete target…
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            )}
            {t.actionable && can("scans:run") && (
              // The New scan flow, this target already chosen. From an app's
              // analysis: "attack this backend" (ApkEndpoints).
              <NewScanForTarget target={t} attack={attack} />
            )}
          </div>
        </div>
        {/* On a phone the tabs are one picker: a row of them would be cut short. */}
        <div className="pb-3 sm:hidden">
          <Select value={tab} onValueChange={(v) => setState({ ...MAP_URL, ...ASK_URL, tab: v })}>
            <SelectTrigger aria-label="Section" className="w-48">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {shown.map((k) => (
                <SelectItem key={k} value={k}>
                  {k === "findings" && open !== undefined
                    ? `${TAB_LABEL[k]} · ${open.toLocaleString()}`
                    : k === "runs" && runs !== undefined
                      ? `${TAB_LABEL[k]} · ${runs.toLocaleString()}`
                      : TAB_LABEL[k]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <TabsList aria-label="Target sections" className="hidden sm:flex">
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
          {shown.includes("requests") && <TabsTrigger value="requests">Requests</TabsTrigger>}
          {shown.includes("coverage") && <TabsTrigger value="coverage">Coverage</TabsTrigger>}
          {shown.includes("map") && <TabsTrigger value="map">Map</TabsTrigger>}
          {shown.includes("design") && <TabsTrigger value="design">Design</TabsTrigger>}
          {shown.includes("ask") && <TabsTrigger value="ask">Ask</TabsTrigger>}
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
            projectLoading: project.isLoading,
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

      {/* What was sent to it and what was held back, across its scans. */}
      {shown.includes("requests") && (
        <TabsContent value="requests">
          <PageBody>
            <RequestsPanel targetId={t.id} pentests={!range} />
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

      {/* The target place by place, with how the newest run left each. */}
      {shown.includes("map") && (
        <TabsContent value="map">
          <PageBody>
            <MapPanel targetId={t.id} />
          </PageBody>
        </TabsContent>
      )}

      {/* What the application is meant to do: its design documents, the
          rules read from them, and how those stood. */}
      {shown.includes("design") && (
        <TabsContent value="design">
          <PageBody className="max-w-4xl">
            <DesignPanel target={t} />
          </PageBody>
        </TabsContent>
      )}

      {/* A question about it, answered from the stored records of its project. */}
      {shown.includes("ask") && (
        <TabsContent value="ask">
          <PageBody>
            <AskPanel projectId={t.project_id} targetId={t.id} />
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
      {canDelete && <EditTargetDialog target={t} open={editing} onOpenChange={setEditing} />}
    </Tabs>
  );
  // An app's next build is asked for from its header, whatever tab is open.
  return app ? <BuildUploadProvider target={t}>{page}</BuildUploadProvider> : page;
}

const TYPE_ICON: Record<TargetType, LucideIcon> = {
  web_app: Globe,
  api: Braces,
  host: Server,
  mobile_app: Smartphone,
  network_range: Network,
};

/** One fact about the target under its name, as a chip; a link where it has a page. */
function HeaderChip({
  icon: Icon,
  to,
  label,
  children,
}: {
  icon: LucideIcon;
  to?: string;
  label?: string;
  children: ReactNode;
}) {
  const look =
    "inline-flex h-7 max-w-full items-center gap-1.5 rounded-[var(--radius-md)] border border-border bg-surface px-2 text-xs text-fg-muted";
  const icon = <Icon aria-hidden className="size-3.5 shrink-0 text-fg-subtle" />;
  return (
    <li className="max-w-full">
      {to ? (
        <Link to={to} aria-label={label} className={cn(look, "text-fg hover:bg-surface-hover")}>
          {icon}
          <span className="truncate">{children}</span>
        </Link>
      ) : (
        <span className={look}>
          {icon}
          <span className="min-w-0">{children}</span>
        </span>
      )}
    </li>
  );
}

/** A tab's count, as the kit's TabsTrigger shows one, with thousands separated. */
function TabCount({ n }: { n: number | undefined }) {
  // The space is for the tab's text ("Findings 3", not "Findings3"): the
  // gap between the two is drawn by the tab's own layout.
  return n === undefined ? null : (
    <>
      {" "}
      <span className="font-mono text-2xs text-fg-subtle tabular-nums">{n.toLocaleString()}</span>
    </>
  );
}

/** "Window closes 13 Dec": the project's authorization window, under the name.
 *  None for a closed project: its state says so. */
function windowWords(p: Project): string | null {
  if (p.status === "closed") return null;
  const w = windowPhase(p.window_start, p.window_end);
  if (w.phase === "open") return `Window closes ${shortDate(p.window_end)}`;
  if (w.phase === "upcoming") return `Window opens ${shortDate(p.window_start)}`;
  return `Window closed ${shortDate(p.window_end)}`;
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
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  // A catalog already built stays readable whatever the edition.
  const locked = !!useEntitlements().needs("focus");
  const specs = useQuery({
    queryKey: ["specs", t.id],
    queryFn: () => api.get<SpecDocument[]>(`/targets/${t.id}/specs`),
  });
  const approved = (specs.data ?? []).reduce((n, s) => n + s.approved_count, 0);
  const built = (specs.data?.length ?? 0) > 0;
  // A spec nobody has reviewed yet: its functions all wait for a decision.
  const unreviewed = (specs.data ?? []).find((s) => s.approved_at === null && s.function_count > 0) ?? null;
  const canPropose = can("ai:propose") && !!unreviewed;
  // A review of it already proposed waits for a decision: not proposed twice.
  const waiting = useQuery({
    queryKey: ["ai-proposals", "spec", t.project_id],
    queryFn: () =>
      api.get<AiProposal[]>(`/ai/proposals?agent=spec&status=pending&project_id=${encodeURIComponent(t.project_id)}`),
    enabled: canPropose,
  });
  const proposed = !!unreviewed && (waiting.data ?? []).some((p) => p.subject_id === unreviewed.id);
  const propose = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent: "spec", subject_id: unreviewed!.id }),
    onSuccess: () => {
      for (const key of [["ai-proposals"], ["ai-stats"]]) qc.invalidateQueries({ queryKey: key });
      toast("Catalog review proposed", {
        tone: "success",
        description: "It waits in Approvals for a decision; the catalog is unchanged until then.",
      });
    },
    onError: (e) => toast("Couldn't propose a review", { tone: "error", description: (e as ApiError).message }),
  });
  if (locked && specs.isSuccess && !built) {
    return (
      <LockedPanel eyebrow="Focus scans" title="Function catalog">
        <EditionLock feature="focus" name="Function catalogs" plural />
      </LockedPanel>
    );
  }
  return (
    <Panel>
      <PanelHeader
        eyebrow="Focus scans"
        title="Function catalog"
        info={
          <>
            <p>The functions a spec of this target describes. A Focus scan tests the approved ones only.</p>
            {can("ai:propose") && (
              <p>
                The Spec agent can propose which functions to approve or exclude, and how sensitive their data is.
                A person approves the proposal before anything changes.
              </p>
            )}
          </>
        }
      />
      <div className="space-y-2 px-3.5 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-fg-subtle">
            {specs.isPending
              ? "Loading…"
              : built
                ? `${approved.toLocaleString()} approved · ${specs.data!.length} spec${specs.data!.length !== 1 ? "s" : ""}`
                : "No spec yet"}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            {canPropose &&
              (proposed ? (
                <span className="text-xs text-fg-muted">Review proposed · waiting for approval</span>
              ) : (
                <Button size="sm" loading={propose.isPending} onClick={() => propose.mutate()}>
                  <Sparkles /> Propose a catalog review
                </Button>
              ))}
            <Button size="sm" variant="secondary" disabled={!built && locked} onClick={() => setOpen(true)}>
              <ListChecks /> {built ? "Manage catalog" : "Build catalog"}
            </Button>
          </div>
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
