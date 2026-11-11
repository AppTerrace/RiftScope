import { useQuery } from "@tanstack/react-query";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { ArrowLeft, ListChecks, Radar, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useState } from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  ErrorState,
  LoadingState,
  Panel,
  PanelHeader,
  StatusDot,
} from "@/components/ui";
import { ApkPanel } from "@/features/apk/ApkPanel";
import { AuditTimeline } from "@/features/audit/AuditTimeline";
import { useAuth } from "@/features/auth/useAuth";
import { FindingsPanel } from "@/features/findings/FindingsPanel";
import { RunScanDialog } from "@/features/scans/RunScanDialog";
import { ScansPanel } from "@/features/scans/ScansPanel";
import { SpecCatalogDialog } from "@/features/specs/SpecCatalogDialog";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { TARGET_TYPE, VERIFICATION_STATUS } from "@/lib/labels";
import type { SpecDocument } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { DeleteTargetButton } from "./DeleteTargetDialog";
import { SchedulesPanel } from "./SchedulesPanel";
import { TargetAuthPanel } from "./TargetAuthPanel";
import { TargetScanSettingsPanel } from "./TargetScanSettingsPanel";
import { TargetVerificationPanel } from "./TargetVerificationPanel";

/** One target's workspace: whether it may be tested and why, its verification,
 *  and everything that has happened to it (scans, findings, audit trail). */
export function TargetPage() {
  const { projectId = "", targetId = "" } = useParams();
  const { can } = useAuth();
  const navigate = useNavigate();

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

  return (
    <div>
      {/* Header */}
      <div className="border-b border-border bg-surface px-4 pt-4 sm:px-6">
        <Link
          to={`/projects/${t.project_id}`}
          className="inline-flex items-center gap-1.5 text-xs text-fg-muted hover:text-fg"
        >
          <ArrowLeft className="size-3.5" /> {t.project_name}
        </Link>
        <div className="mt-2 flex flex-wrap items-start justify-between gap-4 pb-4">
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
            <p className="mt-1 truncate font-mono text-xs text-fg-muted">{t.base_url}</p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <StatusDot tone={vs.tone} label={vs.label} />
              <span className="h-4 w-px bg-border" />
              <Badge tone={t.status === "ready" ? "accent" : "outline"} mono>
                {t.status}
              </Badge>
              <Badge tone="outline">{TARGET_TYPE[t.type]}</Badge>
              {t.actionable ? (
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
      </div>

      <PageBody className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[minmax(0,1fr)_360px] xl:grid-cols-[minmax(0,1fr)_380px]">
        {/* What happened to this target. */}
        <div className="space-y-5">
          {can("targets:read") && <ScansPanel targetId={t.id} />}
          {can("targets:read") && <SchedulesPanel targetId={t.id} />}
          {can("targets:read") && <ApkPanel targetId={t.id} />}
          {can("findings:read") && <FindingsPanel targetId={t.id} />}
          {can("audit:read") && <ActivityPanel targetId={t.id} />}
        </div>

        {/* Whether it may be tested, and the controls that change that. */}
        <div className="space-y-5">
          <GatePanel target={t} />
          <TargetVerificationPanel target={t} />
          {can("targets:manage") && <TargetAuthPanel target={t} />}
          {can("targets:read") && <TargetScanSettingsPanel target={t} />}
          {can("scans:run") && <CatalogPanel target={t} />}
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
    </div>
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
  const specs = useQuery({
    queryKey: ["specs", t.id],
    queryFn: () => api.get<SpecDocument[]>(`/targets/${t.id}/specs`),
  });
  const approved = (specs.data ?? []).reduce((n, s) => n + s.approved_count, 0);
  return (
    <Panel>
      <PanelHeader eyebrow="Focus scans" title="Function catalog" />
      <div className="flex items-center justify-between gap-3 px-3.5 py-3">
        <p className="text-xs text-fg-subtle">
          {specs.data && specs.data.length > 0
            ? `${approved} approved · ${specs.data.length} spec${specs.data.length !== 1 ? "s" : ""}`
            : "Ingest a spec to scope a Focus scan."}
        </p>
        <Button size="sm" variant="secondary" onClick={() => setOpen(true)}>
          <ListChecks /> {specs.data?.length ? "Manage catalog" : "Build catalog"}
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
