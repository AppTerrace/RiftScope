import { useQuery } from "@tanstack/react-query";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { ArrowLeft, ListChecks, Network, Radar, ShieldAlert, ShieldCheck, Smartphone, X } from "lucide-react";
import { useState } from "react";
import { Link, Navigate, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  ErrorState,
  LoadingState,
  Panel,
  PanelHeader,
  StatusDot,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { ApkBuildsPanel, EarlierApkBuilds } from "@/features/apk/ApkBuildsPanel";
import { AuditTimeline } from "@/features/audit/AuditTimeline";
import { useAuth } from "@/features/auth/useAuth";
import { FindingsPanel } from "@/features/findings/FindingsPanel";
import { FlowsPanel } from "@/features/flows/FlowsPanel";
import { CoveragePanel } from "@/features/methodology/CoveragePanel";
import { PentestPanel } from "@/features/pentests/PentestPanel";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { RunScanDialog } from "@/features/scans/RunScanDialog";
import { ScansPanel } from "@/features/scans/ScansPanel";
import { SpecCatalogDialog } from "@/features/specs/SpecCatalogDialog";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { displayAddress } from "@/lib/format";
import { TARGET_TYPE, VERIFICATION_STATUS } from "@/lib/labels";
import type { SpecDocument } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { DeleteTargetButton } from "./DeleteTargetDialog";
import { SchedulesPanel } from "./SchedulesPanel";
import { TargetAuthPanel } from "./TargetAuthPanel";
import { TargetScanSettingsPanel } from "./TargetScanSettingsPanel";
import { TargetVerificationPanel } from "./TargetVerificationPanel";

type Tab = "overview" | "coverage" | "activity" | "settings";

/** One target's workspace, in tabs: what was run and found beside whether it
 *  may be tested (Overview), what was tested (Coverage), its audit trail
 *  (Activity), and how it is scanned — login, scan settings, catalog, flows
 *  (Settings). The tab is in the URL (?tab=…), so it can be linked to. */
export function TargetPage() {
  const { projectId = "", targetId = "" } = useParams();
  const [params] = useSearchParams();
  const attack = params.get("scan") === "attack";
  const { can } = useAuth();
  const navigate = useNavigate();
  const [state, setState] = useQueryState({ tab: "overview" });

  const query = useQuery({
    queryKey: ["target", targetId],
    queryFn: () => api.get<TargetRow>(`/targets/${targetId}`),
  });

  if (query.isPending) {
    return (
      <PageBody>
        <LoadingState label="Loading target" />
      </PageBody>
    );
  }
  if (query.isError) {
    return (
      <PageBody>
        <ErrorState
          title="Target not found"
          message={(query.error as ApiError).message}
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

  const t = query.data;
  // A link that names the wrong project still lands on the right page.
  if (t.project_id !== projectId) {
    return <Navigate to={`/projects/${t.project_id}/targets/${t.id}`} replace />;
  }
  const vs = VERIFICATION_STATUS[t.verification_status];
  // A mobile app is a file that was analysed, not an address: it has builds
  // where another target has scans, and no gate, ownership check or login.
  const app = t.type === "mobile_app";
  // A network range has hosts, not an application: it passes the gate and is
  // verified like another target, but has no login, catalog or web settings.
  const range = t.type === "network_range";

  // Which tabs this target has, for this user: a mobile app and a network
  // range keep no coverage; Settings is there when there is something in it.
  const shown: Tab[] = [
    "overview",
    ...(!app && !range && can("targets:read") ? (["coverage"] as const) : []),
    ...(can("audit:read") ? (["activity"] as const) : []),
    // A web target's scan settings are read by anyone who reads it; an app
    // has only its Delete here.
    ...((!app && can("targets:read")) || can("targets:manage") ? (["settings"] as const) : []),
  ];
  const tab = oneOf<Tab>(state.tab, shown, "overview");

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
        <div className="mt-2 flex flex-wrap items-start justify-between gap-4 pb-3">
          <div className="min-w-0">
            {/* A label reads as prose; a bare address reads as code. */}
            <h1
              className={cn(
                "truncate text-xl font-semibold tracking-[-0.015em] text-fg",
                !t.label && "font-mono",
              )}
            >
              {t.label || t.hostname}
            </h1>
            <p className="mt-1 truncate font-mono text-xs text-fg-muted">{displayAddress(t.base_url)}</p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              {!app && (
                <>
                  <StatusDot tone={vs.tone} label={vs.label} />
                  <span className="h-4 w-px bg-border" />
                  <Badge tone={t.status === "ready" ? "accent" : "outline"} mono>
                    {t.status}
                  </Badge>
                </>
              )}
              <Badge tone="outline">
                {app && <Smartphone />}
                {range && <Network />}
                {TARGET_TYPE[t.type]}
              </Badge>
              {app ? (
                <Badge tone="outline" title={t.gate_reasons.join(" · ")}>
                  Static analysis
                </Badge>
              ) : t.actionable ? (
                <Badge tone="accent">
                  <ShieldCheck /> Actionable
                </Badge>
              ) : (
                <Badge tone="outline">Locked</Badge>
              )}
              {t.scan_settings?.accept_invalid_certificate && (
                <Badge tone="danger" title="Scan settings: this target's certificate is accepted without verification">
                  <ShieldAlert /> Certificate not verified
                </Badge>
              )}
            </div>
          </div>
          {t.actionable && can("scans:run") && (
            <RunScanDialog
              target={t}
              // From an app's analysis: "attack this backend" (ApkEndpoints).
              attack={attack}
              trigger={
                <DialogPrimitive.Trigger asChild>
                  <Button variant="primary">
                    <Radar /> Run scan
                  </Button>
                </DialogPrimitive.Trigger>
              }
            />
          )}
        </div>
        <TabsList aria-label="Target sections">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          {shown.includes("coverage") && <TabsTrigger value="coverage">Coverage</TabsTrigger>}
          {shown.includes("activity") && <TabsTrigger value="activity">Activity</TabsTrigger>}
          {shown.includes("settings") && <TabsTrigger value="settings">Settings</TabsTrigger>}
        </TabsList>
      </div>

      {/* Only the open tab is mounted, so only it asks the API for anything. */}
      <TabsContent value="overview">
        <PageBody className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[minmax(0,1fr)_360px] xl:grid-cols-[minmax(0,1fr)_380px]">
          {/* What was run against this target, and what it found. */}
          <div className="space-y-5">
            {app
              ? // Keyed: an upload under way on one app's page is not another's.
                can("targets:read") && <ApkBuildsPanel key={t.id} target={t} />
              : can("targets:read") && (
                  <>
                    {/* The rounds of a pentest are scans: they are approved and followed below. */}
                    {!range && <PentestPanel target={t} />}
                    <ScansPanel targetId={t.id} />
                    <SchedulesPanel targetId={t.id} range={range} />
                    {!range && <EarlierApkBuilds key={t.id} target={t} />}
                  </>
                )}
            {can("findings:read") && <FindingsPanel targetId={t.id} app={app} />}
          </div>

          {/* Whether it may be tested, and why. */}
          <div className="space-y-5">
            {app ? (
              <AppPanel ios={t.base_url.startsWith("ios://")} />
            ) : (
              <>
                <GatePanel target={t} />
                {range && <RangePanel />}
                <TargetVerificationPanel target={t} />
              </>
            )}
          </div>
        </PageBody>
      </TabsContent>

      {/* What was tested, beside what was found. Not kept for an app or a range. */}
      {shown.includes("coverage") && (
        <TabsContent value="coverage">
          <PageBody>
            <CoveragePanel target={t} />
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

      {/* How it is scanned: the login, the scan settings, the catalog and the
          flows a scan goes by — and taking the target away. */}
      {shown.includes("settings") && (
        <TabsContent value="settings">
          <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-2">
            {!app && (
              <div className="space-y-5">
                {!range && can("targets:manage") && <TargetAuthPanel target={t} />}
                {can("targets:read") && <TargetScanSettingsPanel target={t} />}
              </div>
            )}
            <div className="space-y-5">
              {!app && !range && can("scans:run") && <CatalogPanel target={t} />}
              {!app && !range && can("targets:read") && <FlowsPanel target={t} />}
              {can("targets:manage") && (
                <Panel>
                  <PanelHeader eyebrow="Danger zone" title="Delete target" />
                  <div className="flex items-center justify-between gap-3 px-3.5 py-3">
                    <p className="text-xs text-fg-subtle">Removes it with its scans, findings and history.</p>
                    <DeleteTargetButton target={t} onDeleted={() => navigate(`/projects/${t.project_id}`)} />
                  </div>
                </Panel>
              )}
            </div>
          </PageBody>
        </TabsContent>
      )}
    </Tabs>
  );
}

/** What a mobile app target is, where a web target shows its gate. */
function AppPanel({ ios }: { ios: boolean }) {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Mobile app"
        title="How it is tested"
        info={
          <>
            <p>
              What is found is filed below with this target&apos;s findings.{" "}
              {ios
                ? "Where MobSF and the AI review are set up, they follow the built-in checks in the background."
                : "Where MobSF, the decompilers and the AI review are set up, they follow the built-in checks in the background."}
            </p>
            <p>
              Nothing is sent over the network for it, so there is no ownership check, authorization gate,
              scan or schedule. Its backends are tested as the project&apos;s web and API targets: the paths
              the app names can be sent to their Function Catalog from a build&apos;s analysis.
            </p>
          </>
        }
      />
      <div className="px-3.5 py-3 text-xs text-fg-muted">
        <p>
          This target is an {ios ? "iOS" : "Android"} app. Each build you upload is analysed here — never
          installed or run.
          {ios &&
            " An iOS app is not decompiled: an executable still encrypted by the App Store cannot be read, so upload the build your team made."}
        </p>
      </div>
    </Panel>
  );
}

/** What a network range target is, and why it has no login or catalog. */
function RangePanel() {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Network range"
        title="How it is tested"
        info={
          <>
            <p>
              A scan finds the hosts in it, then asks each host found on a list of TCP ports: a connection
              is opened, what the service says first is read for a moment, and it is closed. Nothing is
              sent and no login is tried.
            </p>
            <p>
              A range has no application, so there is no login, function catalog, Focus scan, crawl or
              external engine for it.
            </p>
          </>
        }
      />
      <div className="px-3.5 py-3 text-xs text-fg-muted">
        <p>
          This target is a range of addresses. Scanning it needs{" "}
          <span className="font-medium text-fg">Allow port scans</span> on the project, and{" "}
          <span className="font-medium text-fg">Allow private and internal addresses</span> when the range
          is inside a private network.
        </p>
      </div>
    </Panel>
  );
}

function GatePanel({ target: t }: { target: TargetRow }) {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Gate"
        actions={
          t.actionable ? (
            <Badge tone="accent">
              <ShieldCheck /> Actionable
            </Badge>
          ) : (
            <Badge tone="outline">Locked</Badge>
          )
        }
      />
      <div className="px-3.5 py-3 text-xs">
        {t.actionable ? (
          <p className="text-fg-muted">This target has cleared every gate. Scans are allowed.</p>
        ) : (
          <ul className="space-y-1">
            {t.gate_reasons.map((r) => (
              <li key={r} className="flex items-start gap-1.5 text-fg-muted">
                <X className="mt-0.5 size-3 shrink-0 text-danger" />
                {r}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Panel>
  );
}

function CatalogPanel({ target: t }: { target: TargetRow }) {
  const [open, setOpen] = useState(false);
  const focus = useEntitlements().has("focus");
  const specs = useQuery({
    queryKey: ["specs", t.id],
    queryFn: () => api.get<SpecDocument[]>(`/targets/${t.id}/specs`),
  });
  const approved = (specs.data ?? []).reduce((n, s) => n + s.approved_count, 0);
  const built = (specs.data?.length ?? 0) > 0;
  return (
    <Panel>
      <PanelHeader eyebrow="Focus scans" title="Function catalog" actions={<EditionBadge feature="focus" />} />
      <div className="flex items-center justify-between gap-3 px-3.5 py-3">
        <p className="text-xs text-fg-subtle">
          {specs.data && specs.data.length > 0
            ? `${approved} approved · ${specs.data.length} spec${specs.data.length !== 1 ? "s" : ""}`
            : "Ingest a spec to scope a Focus scan."}
        </p>
        {/* A catalog already built stays readable whatever the edition. */}
        <Button size="sm" variant="secondary" disabled={!built && !focus} onClick={() => setOpen(true)}>
          <ListChecks /> {built ? "Manage catalog" : "Build catalog"}
        </Button>
      </div>
      <SpecCatalogDialog target={t} open={open} onOpenChange={setOpen} />
    </Panel>
  );
}

function ActivityPanel({ targetId }: { targetId: string }) {
  return (
    <Panel className="overflow-hidden">
      <PanelHeader eyebrow="Audit" title="Activity" />
      <AuditTimeline targetId={targetId} />
    </Panel>
  );
}
