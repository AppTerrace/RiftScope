import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bot,
  Check,
  ChevronDown,
  Cpu,
  EyeOff,
  FileSearch,
  FileText,
  LibraryBig,
  Lock,
  Radar,
  ShieldAlert,
  Smartphone,
  ShieldCheck,
  Sparkles,
  WifiOff,
  Wrench,
  X,
} from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  Panel,
  PanelBody,
  PanelHeader,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  StatusDot,
  type Severity,
  TableSkeleton,
  Tooltip,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { AgentKind, AiAgent, AiProposal, AiStatus, ProposalStatus } from "@/lib/types_ext";
import type { Project, FindingRow } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

const AGENT_ICON: Record<AgentKind, typeof Bot> = {
  spec: FileSearch,
  planner: Radar,
  triage: ShieldAlert,
  reporter: FileText,
  remediation: Wrench,
  apk_review: Smartphone,
};

const STATUS_META: Record<
  ProposalStatus,
  { label: string; dot: "accent" | "neutral" | "danger" | "pending"; badge: "accent" | "outline" | "danger" }
> = {
  pending: { label: "Pending", dot: "pending", badge: "outline" },
  applied: { label: "Applied", dot: "accent", badge: "accent" },
  approved: { label: "Approved", dot: "accent", badge: "accent" },
  rejected: { label: "Rejected", dot: "danger", badge: "danger" },
};

export function AiConsolePage() {
  const { can } = useAuth();
  const canApprove = can("ai:approve");
  const [filter, setFilter] = useState<ProposalStatus | "all">("pending");

  const statusQ = useQuery({ queryKey: ["ai-status"], queryFn: () => api.get<AiStatus>("/ai") });
  const agentsQ = useQuery({ queryKey: ["ai-agents"], queryFn: () => api.get<AiAgent[]>("/ai/agents") });
  const proposalsQ = useQuery({
    queryKey: ["ai-proposals"],
    queryFn: () => api.get<AiProposal[]>("/ai/proposals?limit=200"),
  });

  const s = statusQ.data;
  const all = useMemo(() => proposalsQ.data ?? [], [proposalsQ.data]);
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: all.length };
    for (const p of all) c[p.status] = (c[p.status] ?? 0) + 1;
    return c;
  }, [all]);
  // A human approved both "applied" (the change was written) and "approved"
  // (advisory, nothing to write), so one tab lists and counts the two; each
  // row's badge still says which it was.
  const rows = useMemo(
    () =>
      filter === "all"
        ? all
        : all.filter((p) => p.status === filter || (filter === "applied" && p.status === "approved")),
    [all, filter],
  );

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="AI Console"
        description="The AI only proposes — every suggestion is reviewed and approved by a human before the deterministic engine acts. Target content is passed as data, never instructions, and evidence is redacted before any model sees it."
        actions={<NewProposalButton agents={agentsQ.data ?? []} enabled={!!s?.enabled && s.mode !== "misconfigured"} />}
      />
      <PageBody className="space-y-4">
        {s?.error && (
          <p className="flex items-start gap-2 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" />
            <span>AI is misconfigured: {s.error}</span>
          </p>
        )}
        {s?.models_licensed === false && (
          <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 text-sm text-fg-muted">
            <Lock className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
            <span>
              Model-backed proposals are not part of this edition: the built-in proposer answers instead.
            </span>
            <EditionBadge feature="ai.models" />
          </div>
        )}

        {/* Status strip */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <StatTile
            label="AI layer"
            loading={statusQ.isPending}
            value={
              s && (
                <StatusDot
                  tone={!s.enabled || s.mode === "disabled" ? "neutral" : s.mode === "misconfigured" ? "danger" : "accent"}
                  label={!s.enabled ? "Disabled" : s.mode === "misconfigured" ? "Misconfigured" : "Propose-only"}
                />
              )
            }
            sub={s ? "Human approval required for every change" : ""}
          />
          <StatTile
            label="Model"
            loading={statusQ.isPending}
            value={s && <span className="flex items-center gap-2"><Cpu className="size-4 text-fg-muted" />{s.model_label}</span>}
            sub={
              s && (
                <span className="inline-flex items-center gap-1.5">
                  {s.offline ? (
                    <Badge tone="outline" mono><WifiOff /> offline</Badge>
                  ) : (
                    <Badge tone="outline" mono>hosted</Badge>
                  )}
                  {s.air_gapped && <Badge tone="outline" mono><ShieldCheck /> air-gapped</Badge>}
                </span>
              )
            }
          />
          <StatTile
            label="Safeguards"
            loading={statusQ.isPending}
            value={
              s && (
                <span className="flex items-center gap-2 text-base">
                  <EyeOff className="size-4 text-fg-muted" />
                  {s.redact_pii ? "Redaction on" : "Secrets redacted"}
                </span>
              )
            }
            sub="Data-boundary prompting · evidence redacted pre-model"
          />
        </div>

        {/* Agents */}
        <Panel>
          <PanelHeader eyebrow="Agents" title="Propose-only agents" />
          {agentsQ.isPending ? (
            <PanelBody><TableSkeleton rows={2} cols={2} /></PanelBody>
          ) : (
            <PanelBody className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {(agentsQ.data ?? []).map((a) => {
                const Icon = AGENT_ICON[a.kind] ?? Bot;
                return (
                  <div key={a.kind} className="flex gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
                    <Icon className="mt-0.5 size-4 shrink-0 text-accent-text" />
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-sm font-medium text-fg">{a.title}</span>
                        <Badge tone="outline" mono>{a.subject_type}</Badge>
                      </div>
                      <p className="mt-0.5 text-xs text-fg-muted">{a.description}</p>
                    </div>
                  </div>
                );
              })}
            </PanelBody>
          )}
        </Panel>

        {/* Proposals inbox */}
        <Panel>
          <PanelHeader
            eyebrow="Review"
            title="Proposals"
            actions={
              <Segmented<ProposalStatus | "all">
                label="Filter proposals"
                value={filter}
                onChange={setFilter}
                options={[
                  { value: "pending", label: "Pending", count: counts.pending ?? 0 },
                  { value: "applied", label: "Approved", count: (counts.applied ?? 0) + (counts.approved ?? 0) },
                  { value: "rejected", label: "Rejected", count: counts.rejected ?? 0 },
                  { value: "all", label: "All", count: counts.all ?? 0 },
                ]}
              />
            }
          />
          {proposalsQ.isPending ? (
            <PanelBody><TableSkeleton rows={3} cols={3} /></PanelBody>
          ) : proposalsQ.isError ? (
            <ErrorState message={(proposalsQ.error as Error).message} onRetry={() => void proposalsQ.refetch()} />
          ) : rows.length === 0 ? (
            <PanelBody>
              <EmptyState
                icon={Sparkles}
                title={filter === "pending" ? "No proposals to review" : "No proposals yet"}
                description="Use “Propose with AI” to generate a suggestion. Each one waits here for your approval."
              />
            </PanelBody>
          ) : (
            <div className="divide-y divide-border">
              {rows.map((p) => (
                <ProposalRow key={p.id} proposal={p} canApprove={canApprove} />
              ))}
            </div>
          )}
        </Panel>
      </PageBody>
    </div>
  );
}

/* ── pieces ──────────────────────────────────────────────────────────────── */

function StatTile({ label, value, sub, loading }: { label: string; value: ReactNode; sub: ReactNode; loading?: boolean }) {
  return (
    <Panel className="px-3.5 py-3">
      <div className="label-mono mb-2">{label}</div>
      <div className="text-base font-semibold text-fg">{loading ? <span className="text-fg-subtle">—</span> : value}</div>
      <div className="mt-1 truncate text-xs text-fg-muted">{loading ? "" : sub}</div>
    </Panel>
  );
}

interface ProposedCodeFinding {
  title?: string;
  severity?: string;
  confidence?: string;
  cwe?: string;
  file?: string;
  line?: number | null;
  description?: string;
  evidence?: string;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

/** What an APK code review proposes to file: each finding with where it is in
 *  the code and the lines it rests on. Approving files all of them, so they
 *  are shown — not counted — before anyone approves. */
function ProposedCodeFindings({ proposed }: { proposed: Record<string, unknown> }) {
  const findings = (Array.isArray(proposed.findings) ? proposed.findings : []) as ProposedCodeFinding[];
  if (findings.length === 0) return <p className="text-sm text-fg-muted">The review proposes no findings.</p>;
  return (
    <ul aria-label="Proposed findings" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
      {findings.map((f, i) => (
        <li key={i} className="space-y-1 px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            {SEVERITIES.includes(f.severity ?? "") && <SeverityBadge severity={f.severity as Severity} />}
            <span className="text-sm text-fg">{f.title}</span>
          </div>
          <div className="font-mono text-2xs [overflow-wrap:anywhere] text-fg-subtle">
            {f.file}
            {f.line ? `:${f.line}` : ""}
            {f.cwe ? ` · ${f.cwe}` : ""}
            {f.confidence ? ` · ${f.confidence} confidence` : ""}
          </div>
          {f.description && <p className="text-xs text-fg-muted">{f.description}</p>}
          {f.evidence && (
            <pre className="overflow-x-auto rounded-[var(--radius-sm)] bg-bg-subtle px-2 py-1 font-mono text-2xs text-fg">
              {f.evidence}
            </pre>
          )}
        </li>
      ))}
    </ul>
  );
}

function redactionTotal(r: Record<string, number>): number {
  return Object.values(r).reduce((a, b) => a + b, 0);
}

function ProposalRow({ proposal: p, canApprove }: { proposal: AiProposal; canApprove: boolean }) {
  const qc = useQueryClient();
  // A code review is nothing but its findings: one that waits for a decision
  // starts open, so they are read before they are approved.
  const [open, setOpen] = useState(p.agent === "apk_review" && p.status === "pending");
  const Icon = AGENT_ICON[p.agent] ?? Bot;
  const meta = STATUS_META[p.status];
  const redacted = redactionTotal(p.redaction);

  const decide = useMutation({
    mutationFn: (v: { action: "approve" | "reject"; note?: string }) =>
      api.post<AiProposal>(`/ai/proposals/${p.id}/${v.action}`, v.action === "reject" ? { note: v.note ?? "" } : undefined),
    onSuccess: (updated) => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      // The applied change may touch findings/scans/resolutions — refresh broadly.
      for (const key of [["findings"], ["scans"], ["resolutions"], ["ai-status"]]) {
        qc.invalidateQueries({ queryKey: key });
      }
      toast(
        updated.status === "rejected" ? "Proposal rejected" : "Proposal approved",
        { tone: updated.status === "rejected" ? "default" : "success", description: updated.apply_ref || undefined },
      );
    },
    onError: (e) => toast("Couldn't record decision", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <div className="px-3.5 py-3">
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 size-4 shrink-0 text-fg-muted" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="outline" mono>{p.agent}</Badge>
            <span className="text-sm font-medium text-fg">{p.title}</span>
            <StatusDot tone={meta.dot} label={meta.label} />
          </div>
          {p.summary && <p className="mt-0.5 text-sm text-fg-muted">{p.summary}</p>}
          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-2xs text-fg-subtle">
            <span>{p.mode} · {p.model}</span>
            {redacted > 0 && (
              <Tooltip content={Object.entries(p.redaction).map(([k, v]) => `${k}: ${v}`).join(", ")}>
                <span className="inline-flex items-center gap-1 text-fg-muted">
                  <EyeOff className="size-3" /> {redacted} redacted before model
                </span>
              </Tooltip>
            )}
            <span>by {p.created_by_name}</span>
            <span>{dateTime(p.created_at)}</span>
            {p.reviewed_by_name && <span>· reviewed by {p.reviewed_by_name}</span>}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={() => setOpen((o) => !o)}
            aria-expanded={open}
            className="grid size-7 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:bg-surface-hover hover:text-fg"
            aria-label="Toggle details"
          >
            <ChevronDown className={`size-4 transition-transform ${open ? "rotate-180" : ""}`} />
          </button>
          {p.status === "pending" && canApprove && (
            <>
              <Button size="sm" variant="danger" loading={decide.isPending && decide.variables?.action === "reject"} onClick={() => decide.mutate({ action: "reject" })}>
                <X /> Reject
              </Button>
              <Button size="sm" variant="primary" loading={decide.isPending && decide.variables?.action === "approve"} onClick={() => decide.mutate({ action: "approve" })}>
                <Check /> Approve
              </Button>
            </>
          )}
          <PromoteToLibrary proposal={p} />
        </div>
      </div>

      {open && (
        <div className="mt-3 ml-7 space-y-2 border-l border-border pl-3">
          {p.rationale && <p className="text-sm text-fg-muted italic">{p.rationale}</p>}
          {p.agent === "apk_review" && <ProposedCodeFindings proposed={p.proposed} />}
          <dl className="grid grid-cols-1 gap-x-6 gap-y-1.5 sm:grid-cols-2">
            {Object.entries(p.proposed)
              .filter(([k]) => k !== "rationale" && !(p.agent === "apk_review" && k === "findings"))
              .map(([k, v]) => (
                <div key={k} className="min-w-0">
                  <dt className="label-mono">{k.replace(/_/g, " ")}</dt>
                  <dd className="truncate font-mono text-xs text-fg">{renderValue(v)}</dd>
                </div>
              ))}
          </dl>
          {p.decision_note && <p className="text-xs text-fg-subtle">Note: {p.decision_note}</p>}
        </div>
      )}
    </div>
  );
}

/** Approving a remediation proposal records the fix on that one finding. Filing
 *  the same guidance in the shared resolution library — which every project
 *  reads — is this separate, deliberate step, for whoever manages the system. */
function PromoteToLibrary({ proposal: p }: { proposal: AiProposal }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  // Set when the library already has an entry: the server's description of it.
  const [existing, setExisting] = useState<string | null>(null);

  const promote = useMutation({
    mutationFn: (replace: boolean) => api.post<AiProposal>(`/ai/proposals/${p.id}/promote`, { replace }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      qc.invalidateQueries({ queryKey: ["resolutions"] });
      setOpen(false);
      setExisting(null);
      toast("Added to the resolution library", {
        tone: "success",
        description: "Every project will now see this guidance for the weakness.",
      });
    },
    onError: (e) => {
      const err = e as ApiError;
      const detail = err.detail as { code?: unknown } | null | undefined;
      if (err.status === 409 && detail && typeof detail === "object" && detail.code === "guide_exists") {
        setExisting(err.message);
      }
    },
  });

  if (p.agent !== "remediation" || p.status !== "applied") return null;
  if (p.apply_ref.includes("resolution:")) return <Badge tone="outline" mono><LibraryBig /> in library</Badge>;
  if (!can("system:manage")) return null;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) { setExisting(null); promote.reset(); }
      }}
    >
      <Button size="sm" onClick={() => setOpen(true)}>
        <LibraryBig /> Promote to library
      </Button>
      <DialogContent
        title="Promote to the resolution library"
        description="Files this approved guidance as the library entry for the finding's weakness (CWE) on its target's technology stack. The library is shared: every project's findings and reports read it."
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            {existing ? (
              <Button size="sm" variant="danger" loading={promote.isPending} onClick={() => promote.mutate(true)}>
                Replace existing entry
              </Button>
            ) : (
              <Button size="sm" variant="primary" loading={promote.isPending} onClick={() => promote.mutate(false)}>
                Promote
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-3">
          <dl className="space-y-1.5">
            {(["summary", "short_term", "permanent_fix"] as const).map((k) => (
              <div key={k} className="min-w-0">
                <dt className="label-mono">{k.replace(/_/g, " ")}</dt>
                <dd className="text-sm text-fg">{renderValue(p.proposed[k])}</dd>
              </div>
            ))}
          </dl>
          {existing ? (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {existing}. Replacing it is recorded in the audit log together with the text it replaces.
            </p>
          ) : (
            promote.isError && (
              <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                {(promote.error as ApiError).message}
              </p>
            )
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

function renderValue(v: unknown): string {
  if (v == null) return "—";
  if (Array.isArray(v)) return v.length ? `${v.length} item(s)` : "—";
  if (typeof v === "object") return JSON.stringify(v);
  const s = String(v);
  return s.length > 160 ? s.slice(0, 160) + "…" : s || "—";
}

function computeOptions(
  selected: AiAgent | undefined,
  findings: FindingRow[] | undefined,
  projects: Project[] | undefined,
  targets: TargetRow[] | undefined,
): { id: string; label: string }[] {
  if (!selected) return [];
  if (selected.subject_type === "finding") {
    const list =
      selected.kind === "remediation" ? (findings ?? []).filter((f) => f.cwe) : findings ?? [];
    return list.map((f) => ({
      id: f.id,
      label: `[${f.severity}] ${f.title}${f.cwe ? ` · ${f.cwe}` : ""}`,
    }));
  }
  if (selected.subject_type === "project")
    return (projects ?? []).map((e) => ({ id: e.id, label: e.name }));
  // A mobile app is not scanned: there is no scan to plan for it.
  return (targets ?? [])
    .filter((t) => t.type !== "mobile_app")
    .map((t) => ({ id: t.id, label: t.label || t.hostname }));
}

/* ── New proposal ────────────────────────────────────────────────────────── */

function NewProposalButton({ agents, enabled }: { agents: AiAgent[]; enabled: boolean }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [agent, setAgent] = useState<AgentKind | "">("");
  const [subjectId, setSubjectId] = useState("");

  const dialogAgents = agents.filter((a) => ["finding", "project", "target"].includes(a.subject_type));
  const selected = dialogAgents.find((a) => a.kind === agent);

  const findingsQ = useQuery({ queryKey: ["findings"], queryFn: () => api.get<FindingRow[]>("/findings"), enabled: open });
  const projectsQ = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects"), enabled: open });
  const targetsQ = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets"), enabled: open });

  const options = computeOptions(selected, findingsQ.data, projectsQ.data, targetsQ.data);

  const create = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent, subject_id: subjectId }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      setOpen(false);
      setAgent("");
      setSubjectId("");
      toast("Proposal generated", { tone: "success", description: "Review it below, then approve or reject." });
    },
    onError: (e) => toast("Couldn't generate proposal", { tone: "error", description: (e as ApiError).message }),
  });

  if (!can("ai:propose")) return null;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) { setAgent(""); setSubjectId(""); create.reset(); }
      }}
    >
      <Button variant="primary" disabled={!enabled} onClick={() => setOpen(true)}>
        <Sparkles /> Propose with AI
      </Button>
      <DialogContent
        title="Propose with AI"
        description="Pick an agent and a subject. The AI drafts a suggestion; you approve or reject it."
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            <Button size="sm" variant="primary" loading={create.isPending} disabled={!agent || !subjectId} onClick={() => create.mutate()}>
              Generate proposal
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field id="ai-agent" label="Agent">
            <Select value={agent} onValueChange={(v) => { setAgent(v as AgentKind); setSubjectId(""); }}>
              <SelectTrigger id="ai-agent"><SelectValue placeholder="Choose an agent" /></SelectTrigger>
              <SelectContent>
                {dialogAgents.map((a) => (
                  <SelectItem key={a.kind} value={a.kind} hint={a.description}>{a.title}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          {selected && (
            <Field id="ai-subject" label={selected.subject_type === "finding" ? "Finding" : selected.subject_type === "project" ? "Project" : "Target"}>
              <Select value={subjectId} onValueChange={setSubjectId}>
                <SelectTrigger id="ai-subject"><SelectValue placeholder={`Choose a ${selected.subject_type}`} /></SelectTrigger>
                <SelectContent className="max-h-72">
                  {options.length === 0 ? (
                    <div className="px-2 py-3 text-center text-xs text-fg-subtle">Nothing available</div>
                  ) : (
                    options.map((o) => <SelectItem key={o.id} value={o.id}>{o.label}</SelectItem>)
                  )}
                </SelectContent>
              </Select>
            </Field>
          )}
          {create.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(create.error as ApiError).message}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
