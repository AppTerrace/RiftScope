import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  CircleCheck,
  Crosshair,
  FileText,
  Flag,
  MoreHorizontal,
  Play,
  SquarePen,
  Swords,
  Trash2,
  Upload,
} from "lucide-react";
import { useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  ErrorState,
  Field,
  InfoTip,
  Input,
  LoadingState,
  Panel,
  PanelBody,
  PanelHeader,
  PanelToolbar,
  Pagination,
  SeverityBadge,
  StatusDot,
  Switch,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { DeleteProjectDialog } from "@/features/projects/DeleteProjectDialog";
import { TrackerPanel } from "@/features/projects/TrackerPanel";
import { ReportsPanel } from "@/features/reports/ReportsPanel";
import { AddTargetsDialog } from "@/features/targets/AddTargetsDialog";
import { EditionLock } from "@/features/licensing/EditionLock";
import { OpenFindingsCell } from "@/features/targets/SeverityBar";
import { PendingLetters, VerifyWithLetterDialog } from "@/features/targets/SharedLetter";
import { TARGET_CELL } from "@/features/targets/TargetAddress";
import { TargetName } from "@/features/targets/TargetName";
import { TargetStateChip } from "@/features/targets/TargetStateChip";
import { TargetTypeLabel } from "@/features/targets/TargetTypeLabel";
import { useAuth } from "@/features/auth/useAuth";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, calendarDate, dateTime, displayAddress, utcTime, zonedTime } from "@/lib/format";
import { CRITICALITY, PROJECT_STATUS, SCAN_STATUS, TARGET_TYPE } from "@/lib/labels";
import { toast } from "@/lib/toast";
import { targetPath } from "@/lib/nav";
import type { ComplianceFramework, Project } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState } from "@/lib/useQueryState";

// The page's two tabs: what the project is (its targets, reports, window and
// Rules of Engagement), and how it is set up. The open one is in the URL.
const TABS = ["overview", "settings"] as const;
type Tab = (typeof TABS)[number];

/** Whether a target can be acted on depends on its project (active, RoE on
 *  file), so a change to the project refreshes its targets too: the list on
 *  this page, the Targets page, and any open target page. */
function invalidateProject(qc: QueryClient, id: string) {
  qc.invalidateQueries({ queryKey: ["project", id] });
  qc.invalidateQueries({ queryKey: ["projects"] });
  qc.invalidateQueries({ queryKey: ["project-targets", id] });
  qc.invalidateQueries({ queryKey: ["targets"] });
  qc.invalidateQueries({ queryKey: ["target"] });
}

function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

export function ProjectDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const canManage = can("projects:manage");
  const canDelete = can("projects:delete");
  const navigate = useNavigate();
  const canTargets = can("targets:read");
  const canReports = can("reports:read");

  const [params, setParams] = useQueryState({ tab: "overview" });
  const tab = oneOf<Tab>(params.tab, TABS, "overview");
  // The confirmation a More actions item opened.
  const [confirm, setConfirm] = useState<"close" | "delete" | null>(null);

  const eng = useQuery({
    queryKey: ["project", id],
    queryFn: () => api.get<Project>(`/projects/${id}`),
  });

  if (eng.isPending) {
    return (
      <PageBody>
        <LoadingState label="Loading project" />
      </PageBody>
    );
  }
  if (eng.isError) {
    return (
      <PageBody>
        <ErrorState
          title="Project not found"
          message={(eng.error as ApiError).message}
          onRetry={() => void eng.refetch()}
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
  const canClose = canManage && e.status !== "closed";

  return (
    <Tabs value={tab} onValueChange={(v) => setParams({ tab: v })}>
      {/* Header */}
      <div className="border-b border-border bg-surface px-4 pt-4 sm:px-6">
        <Link
          to="/projects"
          className="inline-flex items-center gap-1.5 text-xs text-fg-muted hover:text-fg"
        >
          <ArrowLeft className="size-3.5" /> Projects
        </Link>
        <div className="mt-2 flex flex-wrap items-start justify-between gap-4 pb-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-semibold tracking-[-0.015em] text-fg">{e.name}</h1>
              <StatusDot tone={st.tone} label={st.label} pulse={e.status === "active" && e.window_open} />
            </div>
            <p className="mt-1 text-sm text-fg-muted">{e.organization_name}</p>
          </div>
          {(canManage || canDelete) && (
            <div className="flex items-center gap-2">
              {(canClose || canDelete) && (
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button size="icon" aria-label="More actions">
                      <MoreHorizontal />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent>
                    {canClose && (
                      <DropdownMenuItem onSelect={() => setConfirm("close")}>
                        <Flag /> Close project…
                      </DropdownMenuItem>
                    )}
                    {canClose && canDelete && <DropdownMenuSeparator />}
                    {canDelete && (
                      <DropdownMenuItem destructive onSelect={() => setConfirm("delete")}>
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
          <TabsTrigger value="settings">Settings</TabsTrigger>
        </TabsList>
      </div>

      {/* Only the open tab is mounted, so only it asks the API for anything. */}
      <TabsContent value="overview">
        <PageBody className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[minmax(0,1fr)_360px] xl:grid-cols-[minmax(0,1fr)_380px]">
          {/* What's in scope, then the deliverables reporting on it. Each target's scans and
              findings live on its own page. A client viewer has no targets:read, so their
              reports lead this column. */}
          <div className="space-y-5">
            {canTargets && <TargetsPanel project={e} />}
            {canReports && <ReportsPanel projectId={e.id} />}
          </div>

          {/* Side column: what the project is — its window, what it allows, its RoE. */}
          <div className="space-y-5">
            <DetailsPanel project={e} onSettings={() => setParams({ tab: "settings" })} />
            <RoeStatusPanel project={e} onSettings={() => setParams({ tab: "settings" })} />
          </div>
        </PageBody>
      </TabsContent>

      {/* How the project is set up: its Rules of Engagement, what a scan may do,
          what it keeps, what its findings are mapped to, where they are sent. */}
      <TabsContent value="settings">
        <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-2">
          <div className="space-y-5">
            <RoePanel project={e} />
            <DestructiveAuthPanel project={e} />
            <NetworkAuthPanel project={e} />
            <EvidencePanel project={e} />
          </div>
          <div className="space-y-5">
            <CompliancePanel project={e} />
            <TrackerPanel projectId={e.id} />
          </div>
        </PageBody>
      </TabsContent>

      {canClose && (
        <CloseProjectDialog project={e} open={confirm === "close"} onOpenChange={(o) => setConfirm(o ? "close" : null)} />
      )}
      {canDelete && (
        <DeleteProjectDialog
          project={e}
          open={confirm === "delete"}
          onOpenChange={(o) => setConfirm(o ? "delete" : null)}
          onDeleted={() => navigate("/projects")}
        />
      )}
    </Tabs>
  );
}

/** The project's facts at a glance: its window, and — in a line each — what
 *  it allows a scan to do and the frameworks it is held to. They are changed
 *  under Settings. */
function DetailsPanel({ project: e, onSettings }: { project: Project; onSettings: () => void }) {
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
  return (
    <Panel>
      <PanelHeader
        eyebrow="Scope"
        title="Details"
        actions={
          <Button size="sm" variant="ghost" onClick={onSettings}>
            Settings
          </Button>
        }
      />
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
          <span title={utcTime(e.window_start)} className="font-mono text-xs text-fg tabular-nums">
            {zonedTime(e.window_start)}
          </span>
        </Row>
        <Row label="Window closes">
          <span title={utcTime(e.window_end)} className="font-mono text-xs text-fg tabular-nums">
            {zonedTime(e.window_end)}
          </span>
        </Row>
        <Row label="Window state">
          {e.window_open ? (
            <Badge tone="accent">Open now</Badge>
          ) : new Date(e.window_start) > new Date() ? (
            <Badge tone="outline">Not yet open</Badge>
          ) : (
            <Badge tone="outline">Closed</Badge>
          )}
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

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
      <dt className="text-fg-muted">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

/* ── Rules of Engagement ─────────────────────────────────────────────────── */

/** What the Rules of Engagement still lack before a project can be activated
 *  or authorize destructive testing (the API asks for all three). */
function roeMissing(e: Pick<Project, "roe_document" | "roe_signed_by" | "roe_signed_on">): string[] {
  return [
    !e.roe_document && "the signed document",
    !e.roe_signed_by && "who signed it",
    !e.roe_signed_on && "the date it was signed",
  ].filter((x): x is string => !!x);
}

/** "a, b and c". */
function inWords(items: string[]): string {
  return items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

/** The Rules of Engagement at a glance: on file or not, who signed them, and
 *  what is missing. They are uploaded and signed under Settings. */
function RoeStatusPanel({ project: e, onSettings }: { project: Project; onSettings: () => void }) {
  const missing = roeMissing(e);
  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Rules of Engagement"
        actions={
          e.roe_document ? (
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
          <p className="text-fg-muted">Not uploaded. A project can&apos;t be activated without it.</p>
        )}
        {e.roe_signed_by && (
          <p className="text-fg-muted">
            Signed by <span className="text-fg">{e.roe_signed_by}</span>
            {e.roe_signed_on && <> on {calendarDate(e.roe_signed_on)}</>}
          </p>
        )}
        {missing.length > 0 && e.roe_document && (
          <p className="text-[var(--sev-medium)]">Missing: {inWords(missing)}.</p>
        )}
        <button
          type="button"
          onClick={onSettings}
          className="text-xs font-medium text-accent-text underline-offset-2 hover:text-fg hover:underline"
        >
          Change in Settings
        </button>
      </PanelBody>
    </Panel>
  );
}

/** The signed Rules of Engagement: the document, who signed it and when. */
function RoePanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("projects:manage");
  const editable = canManage && e.status !== "closed";
  const fileRef = useRef<HTMLInputElement>(null);
  const [signer, setSigner] = useState(e.roe_signed_by);
  const [signedOn, setSignedOn] = useState(e.roe_signed_on ?? "");

  const invalidate = () => qc.invalidateQueries({ queryKey: ["project", e.id] });

  const upload = useMutation({
    mutationFn: (file: File) => api.put(`/projects/${e.id}/roe`, file),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      toast("RoE uploaded", { tone: "success" });
    },
    onError: (err) => toast("Upload failed", { tone: "error", description: (err as ApiError).message }),
  });
  const saveSigner = useMutation({
    mutationFn: () =>
      api.patch(`/projects/${e.id}`, { roe_signed_by: signer, roe_signed_on: signedOn || null }),
    onSuccess: () => {
      invalidate();
      toast("Signer details saved", { tone: "success" });
    },
    onError: (err) => toast("Couldn't save", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Rules of Engagement"
        actions={
          e.roe_document ? (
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
      <PanelBody className="space-y-3">
        {e.roe_document ? (
          <a
            href={`/api/documents/${e.roe_document.id}`}
            className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 hover:border-border-strong"
          >
            <FileText className="size-4 shrink-0 text-fg-muted" />
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm text-fg">{e.roe_document.filename}</div>
              <div className="font-mono text-2xs text-fg-subtle">
                {fmtBytes(e.roe_document.size)} · sha256 {e.roe_document.sha256.slice(0, 12)}…
              </div>
            </div>
          </a>
        ) : (
          <p className="text-sm text-fg-muted">
            Upload the signed Rules of Engagement. A project can't be activated without it.
          </p>
        )}

        {editable && (
          <>
            <input
              ref={fileRef}
              type="file"
              accept=".pdf,.png,.jpg,.jpeg,.txt"
              className="hidden"
              onChange={(ev) => {
                const f = ev.target.files?.[0];
                if (f) upload.mutate(f);
                // Cleared so choosing the same file again (after a failed upload) still fires.
                ev.target.value = "";
              }}
            />
            <Button
              variant="secondary"
              size="sm"
              className="w-full"
              loading={upload.isPending}
              onClick={() => fileRef.current?.click()}
            >
              <Upload /> {e.roe_document ? "Replace document" : "Upload document"}
            </Button>

            <div className="space-y-2 border-t border-border pt-3">
              <Field id="roe-signer" label="Signed by">
                <Input
                  id="roe-signer"
                  placeholder="Name, title"
                  value={signer}
                  onChange={(ev) => setSigner(ev.target.value)}
                />
              </Field>
              <Field id="roe-date" label="Signed on">
                <Input
                  id="roe-date"
                  type="date"
                  value={signedOn}
                  onChange={(ev) => setSignedOn(ev.target.value)}
                />
              </Field>
              <Button
                size="sm"
                variant="secondary"
                className="w-full"
                loading={saveSigner.isPending}
                disabled={signer === e.roe_signed_by && signedOn === (e.roe_signed_on ?? "")}
                onClick={() => saveSigner.mutate()}
              >
                <SquarePen /> Save signer details
              </Button>
            </div>
          </>
        )}
        {!editable && e.roe_signed_by && (
          <p className="text-xs text-fg-muted">
            Signed by <span className="text-fg">{e.roe_signed_by}</span>
            {e.roe_signed_on && ` on ${e.roe_signed_on}`}.
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

function DestructiveAuthPanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("projects:manage");
  const missing = roeMissing(e);
  const closed = e.status === "closed";
  // Granting needs the edition and the whole signed RoE; revoking needs neither.
  const ent = useEntitlements();
  const locked = !!ent.needs("scan.destructive");
  const canGrant = missing.length === 0 && !locked;
  const editable = canManage && !closed && (e.allow_destructive || canGrant);

  const toggle = useMutation({
    mutationFn: (on: boolean) =>
      on
        ? api.post<Project>(`/projects/${e.id}/destructive-authorization`)
        : api.del<Project>(`/projects/${e.id}/destructive-authorization`),
    onSuccess: (_data, on) => {
      qc.invalidateQueries({ queryKey: ["project", e.id] });
      qc.invalidateQueries({ queryKey: ["projects"] });
      toast(on ? "Destructive testing authorized" : "Destructive authorization revoked", {
        tone: on ? "success" : "default",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Destructive testing"
        info="Off by default. Turn on only when the signed RoE authorizes it; each scan still opts in, and a reviewer approves its plan."
        actions={
          e.allow_destructive ? (
            <Badge tone="danger" mono>
              <Swords /> enabled
            </Badge>
          ) : (
            <Badge tone="outline" mono>
              off
            </Badge>
          )
        }
      />
      <PanelBody className="space-y-2">
        {editable && (
          <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2">
            <span className="min-w-0">
              <span className="block text-sm text-fg">Allow destructive scans</span>
              <span className="block text-xs text-fg-subtle">
                Injection, default passwords, file uploads, intrusive templates, API access tests
              </span>
            </span>
            <Switch
              checked={e.allow_destructive}
              onCheckedChange={(on) => toggle.mutate(on)}
              disabled={toggle.isPending || (!canGrant && !e.allow_destructive)}
              aria-label="Allow destructive scans"
              className="data-[state=checked]:border-danger data-[state=checked]:bg-danger"
            />
          </div>
        )}
        {closed ? (
          <p className="text-xs text-fg-subtle">A closed project can&apos;t be changed.</p>
        ) : !canManage ? (
          <p className="text-xs text-fg-subtle">Only a manager can authorize destructive testing.</p>
        ) : (
          !e.allow_destructive && (
            <>
              {locked && <EditionLock feature="scan.destructive" />}
              {missing.length > 0 && (
                <p className="text-xs text-fg-muted">
                  Missing from the Rules of Engagement: {inWords(missing)}.
                </p>
              )}
            </>
          )
        )}
        {e.allow_destructive && e.destructive_authorized_at && (
          <p className="text-xs text-fg-muted">
            Authorized on <span className="text-fg">{absoluteTime(e.destructive_authorized_at)}</span>.
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

type NetworkGrant = "allow_private_ips" | "allow_port_scan";

const NETWORK_GRANT: Record<NetworkGrant, { label: string; hint: string; on: string; off: string }> = {
  allow_private_ips: {
    label: "Allow private and internal addresses",
    hint: "10.x, 172.16–31.x, 192.168.x and loopback",
    on: "Private and internal addresses allowed",
    off: "Private and internal addresses no longer allowed",
  },
  allow_port_scan: {
    label: "Allow port scans",
    hint: "TCP ports of a target's host, and network ranges",
    on: "Port scans allowed",
    off: "Port scans no longer allowed",
  },
};

/** What the Rules of Engagement authorize on the network: addresses inside a
 *  private network, and a port scan of the targets' hosts. Both are off until
 *  a manager switches them on. */
function NetworkAuthPanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("projects:manage");
  const editable = canManage && e.status !== "closed";

  const toggle = useMutation({
    mutationFn: ({ grant, on }: { grant: NetworkGrant; on: boolean }) =>
      api.patch<Project>(`/projects/${e.id}`, { [grant]: on }),
    onSuccess: (_data, { grant, on }) => {
      // Whether a target passes the gate, and what a scan may ask, depend on these.
      invalidateProject(qc, e.id);
      toast(on ? NETWORK_GRANT[grant].on : NETWORK_GRANT[grant].off, { tone: on ? "success" : "default" });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Network"
        info="Off by default. Turn on only what the signed RoE authorizes."
      />
      <PanelBody className="space-y-2">
        <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
          {(Object.keys(NETWORK_GRANT) as NetworkGrant[]).map((grant) => (
            <li key={grant} className="flex items-center justify-between gap-3 px-3 py-2">
              <span className="min-w-0">
                <span className="block text-sm text-fg">{NETWORK_GRANT[grant].label}</span>
                <span className="block text-xs text-fg-subtle">{NETWORK_GRANT[grant].hint}</span>
              </span>
              <Switch
                checked={e[grant]}
                onCheckedChange={(on) => toggle.mutate({ grant, on })}
                disabled={!editable || toggle.isPending}
                aria-label={NETWORK_GRANT[grant].label}
              />
            </li>
          ))}
        </ul>
        {!canManage ? (
          <p className="text-xs text-fg-subtle">Only a manager can change what is authorized on the network.</p>
        ) : !editable ? (
          <p className="text-xs text-fg-subtle">A closed project can&apos;t be changed.</p>
        ) : null}
      </PanelBody>
    </Panel>
  );
}

/** Whether a finding the scan's browser witnessed keeps a picture of the page.
 *  Off until a manager switches it on: a picture cannot be masked the way
 *  text is, and a page may show personal data. */
function EvidencePanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("projects:manage");
  const editable = canManage && e.status !== "closed";
  const label = "Keep screenshots";

  const toggle = useMutation({
    mutationFn: (on: boolean) => api.patch<Project>(`/projects/${e.id}`, { keep_screenshots: on }),
    onSuccess: (_data, on) => {
      invalidateProject(qc, e.id);
      toast(on ? "Screenshots are kept from the next scan" : "Screenshots are no longer kept", {
        tone: on ? "success" : "default",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader eyebrow="Evidence" title="Screenshots" />
      <PanelBody className="space-y-2">
        <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2">
          <span className="min-w-0">
            <span className="flex items-center gap-1.5 text-sm text-fg">
              {label}
              <InfoTip label={`About ${label}`}>
                A picture of the page where a finding is seen. Passwords and the session are blanked; names
                and addresses on the page are not.
              </InfoTip>
            </span>
            <span className="block text-xs text-fg-subtle">Names and addresses on the page are not blanked.</span>
          </span>
          <Switch
            checked={e.keep_screenshots}
            onCheckedChange={(on) => toggle.mutate(on)}
            disabled={!editable || toggle.isPending}
            aria-label={label}
          />
        </div>
        {!canManage ? (
          <p className="text-xs text-fg-subtle">Only a manager can change what evidence is kept.</p>
        ) : !editable ? (
          <p className="text-xs text-fg-subtle">A closed project can&apos;t be changed.</p>
        ) : null}
      </PanelBody>
    </Panel>
  );
}

/** A framework's name without the list of instruments a report cites in
 *  brackets ("OJK — commercial banks (POJK …)" reads "OJK — commercial
 *  banks"): the list is shown when the count beside it is pointed at. */
const plainName = (label: string) => label.replace(/\s*\(.*\)\s*$/, "");

/** Which compliance frameworks the project is held to: what a finding of it
 *  may be mapped to, and what its reports list. A bank is not a payment
 *  provider — a mapping to rules that do not bind the client is noise. */
function CompliancePanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("projects:manage");
  const editable = canManage && e.status !== "closed";
  const catalog = useQuery({
    queryKey: ["compliance-frameworks"],
    queryFn: () => api.get<ComplianceFramework[]>("/system/compliance-frameworks"),
    staleTime: Infinity,
  });
  const chosen = new Set(e.compliance_frameworks);

  const choose = useMutation({
    mutationFn: (keys: string[]) =>
      api.patch<Project>(`/projects/${e.id}`, { compliance_frameworks: keys }),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      toast("Compliance frameworks updated", {
        tone: "success",
        description: "They apply to new mappings and to the next report.",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });
  const toggle = (key: string, on: boolean) => {
    const next = (catalog.data ?? []).map((f) => f.key).filter((k) => (k === key ? on : chosen.has(k)));
    if (next.length === 0) {
      toast("Choose at least one", { tone: "error", description: "A project is held to at least one framework." });
      return;
    }
    choose.mutate(next);
  };

  return (
    <Panel>
      <PanelHeader
        eyebrow="Compliance"
        title="Frameworks"
        info="Findings are mapped to these, and reports list them. A mapping aids judgement; it is not legal advice."
      />
      <PanelBody className="space-y-2">
        <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
          {(catalog.data ?? []).map((f) => {
            const name = plainName(f.label);
            return (
              <li key={f.key} className="flex items-center justify-between gap-3 px-3 py-2">
                <span className="min-w-0 text-sm text-fg">
                  {name}
                  <span
                    className="ml-2 text-xs text-fg-subtle"
                    title={
                      f.instruments.length
                        ? `Read in: ${f.instruments.map((i) => i.title).join("; ")}`
                        : undefined
                    }
                  >
                    {f.controls} controls
                    {f.instruments.length > 0 &&
                      ` · ${f.instruments.length} regulation${f.instruments.length === 1 ? "" : "s"}`}
                  </span>
                </span>
                <Switch
                  checked={chosen.has(f.key)}
                  onCheckedChange={(on) => toggle(f.key, on)}
                  disabled={!editable || choose.isPending}
                  aria-label={name}
                />
              </li>
            );
          })}
        </ul>
        {!canManage ? (
          <p className="text-xs text-fg-subtle">Only a manager can change which frameworks apply.</p>
        ) : !editable ? (
          <p className="text-xs text-fg-subtle">A closed project can&apos;t be changed.</p>
        ) : null}
      </PanelBody>
    </Panel>
  );
}

function ActivateButton({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const ready = !!e.roe_document && !!e.roe_signed_by && !!e.roe_signed_on;
  const activate = useMutation({
    mutationFn: () => api.post<Project>(`/projects/${e.id}/activate`),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      toast("Project activated", { tone: "success", description: "Targets can now be acted on once verified and in-window." });
    },
    onError: (err) => toast("Can't activate", { tone: "error", description: (err as ApiError).message }),
  });
  const [open, setOpen] = useState(false);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button variant="primary" onClick={() => setOpen(true)}>
        <Play /> Activate
      </Button>
      <DialogContent
        title="Activate project?"
        description="Testing is only ever possible inside an active project's window, and only for verified targets."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={!ready}
              loading={activate.isPending}
              onClick={() => {
                activate.mutate();
                setOpen(false);
              }}
            >
              Activate
            </Button>
          </>
        }
      >
        <ul className="space-y-1.5 text-sm">
          <Precondition met={!!e.roe_document} label="Signed RoE uploaded" />
          <Precondition met={!!e.roe_signed_by} label="Signer recorded" />
          <Precondition met={!!e.roe_signed_on} label="Signing date recorded" />
        </ul>
        {!ready && (
          <p className="mt-3 text-xs text-fg-muted">Complete the Rules of Engagement first.</p>
        )}
      </DialogContent>
    </Dialog>
  );
}

function Precondition({ met, label }: { met: boolean; label: string }) {
  return (
    <li className="flex items-center gap-2">
      <span
        className={met ? "grid size-4 place-items-center rounded-full bg-accent text-accent-fg" : "size-4 rounded-full border border-dashed border-border-strong"}
      >
        {met && <CircleCheck className="size-3" />}
      </span>
      <span className={met ? "text-fg" : "text-fg-muted"}>{label}</span>
    </li>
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

/* ── Targets ─────────────────────────────────────────────────────────────── */

const TARGETS_PAGE_SIZE = 25;

function TargetsPanel({ project: e }: { project: Project }) {
  const { can } = useAuth();
  const canManage = can("targets:manage");
  // Picking targets is for covering them with one authorization letter.
  const canSelect = can("targets:verify") && e.status !== "closed";
  const navigate = useNavigate();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [letterOpen, setLetterOpen] = useState(false);

  const targets = useQuery({
    queryKey: ["project-targets", e.id],
    queryFn: () => api.get<TargetSummary[]>(`/projects/${e.id}/targets`),
  });
  const rows = targets.data ?? [];
  const paging = usePagination(rows, TARGETS_PAGE_SIZE);
  // A mobile app is analysed from its file: it has no gate to pass and no
  // ownership to verify, so it is left out of both counts.
  const network = rows.filter((t) => t.type !== "mobile_app");
  const ready = network.filter((t) => t.actionable).length;

  const selectable = (t: TargetSummary) => t.type !== "mobile_app" && t.verification_status !== "verified";
  // Rows can change under a selection (verified, deleted); only live, selectable ones count.
  const chosen = rows.filter((t) => selected.has(t.id) && selectable(t));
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
            {canManage && e.status !== "closed" && <AddTargetsDialog project={e} />}
          </div>
        }
      />
      {targets.isPending ? (
        <TableSkeleton rows={3} cols={5} />
      ) : targets.isError ? (
        <ErrorState message={(targets.error as Error).message} onRetry={() => void targets.refetch()} />
      ) : rows.length > 0 ? (
        <>
          <PendingLetters project={e} targets={rows} />
          {chosen.length > 0 && (
            <PanelToolbar>
              <span className="text-sm text-fg tabular-nums">
                {chosen.length} selected
              </span>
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
                return (
                  <Tr key={t.id} className="cursor-pointer" onClick={() => navigate(to)}>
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
                      <TargetName target={t} to={to}>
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
                      {t.last_scan_at && t.last_scan_status ? (
                        <div>
                          <div className="text-xs text-fg">
                            {app ? "Analysed" : SCAN_STATUS[t.last_scan_status].label}
                          </div>
                          <div className="font-mono text-2xs whitespace-nowrap text-fg-subtle tabular-nums">
                            {dateTime(t.last_scan_at)}
                          </div>
                        </div>
                      ) : (
                        <span className="text-xs text-fg-subtle">Never</span>
                      )}
                    </Td>
                    <Td className="text-right whitespace-nowrap">
                      <TargetStateChip target={t} />
                    </Td>
                  </Tr>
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
          action={canManage && e.status !== "closed" ? <AddTargetsDialog project={e} /> : undefined}
        />
      )}
    </Panel>
  );
}
