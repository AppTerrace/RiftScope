import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bot,
  Check,
  ChevronDown,
  ClipboardCheck,
  Cpu,
  EyeOff,
  FileSearch,
  FileText,
  LibraryBig,
  Lock,
  Radar,
  Route,
  ShieldAlert,
  Smartphone,
  ShieldCheck,
  Sparkles,
  WifiOff,
  Wrench,
  X,
  TextCursorInput,
} from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";

import { percent, type Period } from "./impact";
import { ImpactPanel } from "./ImpactPanel";
import { PromptPreview } from "./PromptPreview";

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
  InfoTip,
  inputClass,
  Panel,
  PanelBody,
  PanelHeader,
  SearchInput,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  StatusDot,
  type Severity,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tooltip,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dateTime } from "@/lib/format";
import { CATALOG_STATUS, DATA_SENSITIVITY, INPUT_TEST } from "@/lib/labels";
import { toast } from "@/lib/toast";
import { useDebounced } from "@/lib/useDebounced";
import { byFramework } from "@/features/findings/compliance";
import type {
  AgentKind,
  AiAgent,
  AiAgentStats,
  AiBatchResult,
  AiProposal,
  AiStats,
  AiStatus,
  ProposalStatus,
} from "@/lib/types_ext";
import type { DataSensitivity, Project, FindingRow, SpecDocumentDetail } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

const AGENT_ICON: Record<AgentKind, typeof Bot> = {
  spec: FileSearch,
  planner: Radar,
  triage: ShieldAlert,
  reporter: FileText,
  remediation: Wrench,
  apk_review: Smartphone,
  compliance: ClipboardCheck,
  input_tests: TextCursorInput,
  round_designer: Route,
};

/** About what an agent card's two lines of description hold. */
const AGENT_LINES = 100;

const STATUS_META: Record<
  ProposalStatus,
  { label: string; dot: "accent" | "neutral" | "danger" | "pending"; badge: "accent" | "outline" | "danger" }
> = {
  pending: { label: "Pending", dot: "pending", badge: "outline" },
  applied: { label: "Applied", dot: "accent", badge: "accent" },
  approved: { label: "Approved", dot: "accent", badge: "accent" },
  rejected: { label: "Rejected", dot: "danger", badge: "danger" },
};

/** What an agent works on, in words (the API names it spec_document, apk_analysis, …). */
const SUBJECT_LABEL: Record<string, string> = {
  spec_document: "Spec",
  target: "Target",
  finding: "Finding",
  project: "Project",
  apk_analysis: "App build",
  scan: "Scan",
  pentest: "Pentest",
};

export function AiConsolePage() {
  const { can } = useAuth();
  const canApprove = can("ai:approve");
  const [filter, setFilter] = useState<ProposalStatus | "all">("pending");
  const [days, setDays] = useState<Period>(30);

  const statusQ = useQuery({ queryKey: ["ai-status"], queryFn: () => api.get<AiStatus>("/ai") });
  const agentsQ = useQuery({ queryKey: ["ai-agents"], queryFn: () => api.get<AiAgent[]>("/ai/agents") });
  const proposalsQ = useQuery({
    queryKey: ["ai-proposals"],
    queryFn: () => api.get<AiProposal[]>("/ai/proposals?limit=200"),
  });

  const statsQ = useQuery({
    queryKey: ["ai-stats", days],
    queryFn: () => api.get<AiStats>(`/ai/stats?days=${days}`),
    placeholderData: keepPreviousData,
  });
  const agentStats = useMemo(
    () => new Map((statsQ.data?.agents ?? []).map((a) => [a.kind, a])),
    [statsQ.data],
  );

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
        title="AI agents"
        description="The AI only proposes; a person approves every change."
        info="The AI only proposes — every suggestion is reviewed and approved by a human before the deterministic engine acts. Target content is passed as data, never instructions, and evidence is redacted before any model sees it."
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

        <ImpactPanel
          stats={statsQ.data}
          error={statsQ.isError ? (statsQ.error as Error) : null}
          days={days}
          onDays={setDays}
        />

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
                        <Badge tone="outline">{SUBJECT_LABEL[a.subject_type] ?? a.subject_type}</Badge>
                        {/* Two lines on the card; a longer description is all in the tip. */}
                        {a.description.length > AGENT_LINES && <InfoTip label={`About ${a.title}`}>{a.description}</InfoTip>}
                      </div>
                      <p className="mt-0.5 line-clamp-2 text-xs text-fg-muted">{a.description}</p>
                      <AgentRecord agent={a} stats={agentStats.get(a.kind)} days={days} />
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

/** An agent's track record in the period: how often a person accepted what it
 *  proposed, and the minutes one accepted proposal is counted as saving. */
function AgentRecord({ agent, stats, days }: { agent: AiAgent; stats: AiAgentStats | undefined; days: number }) {
  if (!stats) return null;
  const minutes = stats.minutes_each || agent.minutes_saved;
  return (
    <p className="mt-1.5 font-mono text-2xs text-fg-subtle">
      {stats.proposed === 0
        ? `No proposals in ${days} days`
        : `${stats.proposed} proposed · ${
            stats.acceptance_rate === null ? "none decided" : `${percent(stats.acceptance_rate)} accepted`
          }`}
      {minutes ? ` · ${minutes} min each` : ""}
    </p>
  );
}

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

interface ProposedInput {
  key?: string;
  name?: string;
  label?: string;
  kind?: string;
  method?: string;
  path?: string;
  purpose?: string;
  risk?: "low" | "medium" | "high";
  sample?: string | null;
  tests?: string[];
  values?: Record<string, string>;
  why?: string;
}

const RISK_TONE = { high: "danger", medium: "neutral", low: "outline" } as const;

/** What an input-test design proposes, input by input: what each field holds,
 *  how much a broken rule there matters, and the tests of the catalog to send
 *  it. What was not in the catalog, or did not apply, was dropped before the
 *  proposal was stored; approving it plans a scan that still waits for a
 *  person's approval before anything is sent. */
function ProposedInputTests({ proposed }: { proposed: Record<string, unknown> }) {
  const items = (Array.isArray(proposed.inputs) ? proposed.inputs : []) as ProposedInput[];
  if (items.length === 0) return <p className="text-sm text-fg-muted">The design proposes no tests.</p>;
  return (
    <div className="space-y-1.5">
      <ul aria-label="Proposed input tests" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
        {items.map((i) => (
          <li key={i.key} className="space-y-1 px-3 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={RISK_TONE[i.risk ?? "low"]} mono>
                {i.risk ?? "low"}
              </Badge>
              <span className="font-mono text-sm text-fg">{i.name}</span>
              {i.purpose && <span className="text-sm text-fg-muted">{i.purpose}</span>}
              <span className="font-mono text-2xs text-fg-subtle">
                {i.method} {i.path}
                {i.kind ? ` · ${i.kind}` : ""}
                {i.label ? ` · “${i.label}”` : ""}
              </span>
            </div>
            <div className="flex flex-wrap gap-1">
              {(i.tests ?? []).map((t) => (
                <Badge key={t} tone="outline" mono>
                  {INPUT_TEST[t] ?? t}
                </Badge>
              ))}
            </div>
            {/* What of the proposal's own would reach the target: shown, not tucked away. */}
            {(i.sample || Object.keys(i.values ?? {}).length > 0) && (
              <p className="text-xs text-fg [overflow-wrap:anywhere]">
                Proposed values, sent as written:{" "}
                <span className="font-mono">
                  {[
                    ...(i.sample ? [`“${i.sample}” as the valid value`] : []),
                    ...Object.entries(i.values ?? {}).map(([t, v]) => `“${v}” for ${INPUT_TEST[t] ?? t}`),
                  ].join("; ")}
                </span>
              </p>
            )}
            {i.why && <p className="text-xs text-fg-muted">{i.why}</p>}
          </li>
        ))}
      </ul>
      <p className="text-xs text-fg-subtle">
        Approving plans a scan, which waits for a person's approval before anything is sent.{" "}
        <InfoTip label="About the values sent">
          The engine makes the values it sends from the page's own rules; a proposal's own values are listed above,
          each checked against the rule it is for.
        </InfoTip>
      </p>
      {Number(proposed.post_forms) > 0 &&
        (proposed.post_forms_authorized ? (
          <p role="note" className="border-l-2 border-danger bg-danger-weak px-2.5 py-1.5 text-xs text-fg">
            {String(proposed.post_forms)} of the forms {Number(proposed.post_forms) === 1 ? "is" : "are"} sent by
            POST: the scan this plans submits them — once with valid values, once per test — and each submission
            does what the form does.
          </p>
        ) : (
          <p className="text-xs text-fg-subtle">
            Forms sent by POST are left out: the project does not authorize destructive testing.
          </p>
        ))}
    </div>
  );
}

interface ProposedRoundFamily {
  family: string;
  title?: string;
  does?: string;
  effects?: string;
  both_keys?: boolean;
  tries?: number;
  why?: string;
}

/** What the round designer proposes for a pentest's next round: families of
 *  tests from a fixed list, with why, the pages and forms they go back to —
 *  all found by the engine's own crawl — and what it leaves for a person.
 *  Approving plans the round as a scan, which waits for approval itself. */
function ProposedRound({ proposed }: { proposed: Record<string, unknown> }) {
  const families = (Array.isArray(proposed.families) ? proposed.families : []) as ProposedRoundFamily[];
  const pages = (Array.isArray(proposed.pages) ? proposed.pages : []) as { ref: string; path?: string; params?: string[] }[];
  const forms = (Array.isArray(proposed.forms) ? proposed.forms : []) as { ref: string; method?: string; action?: string; fields?: string[] }[];
  const left = (Array.isArray(proposed.left_for_person) ? proposed.left_for_person : []) as string[];
  const cannot = (Array.isArray(proposed.not_available) ? proposed.not_available : []) as { family: string; title?: string; reason?: string }[];
  const pathOf = (url?: string) => {
    try {
      const u = new URL(url ?? "");
      return u.pathname + u.search;
    } catch {
      return url ?? "";
    }
  };
  return (
    <div className="space-y-2">
      <ul aria-label="Proposed families of tests" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
        {families.map((f) => (
          <li key={f.family} className="space-y-0.5 px-3 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium text-fg">{f.title ?? f.family}</span>
              {f.both_keys && (
                <Badge tone="danger" mono>
                  state-changing
                </Badge>
              )}
              {(f.tries ?? 0) > 0 && <span className="font-mono text-2xs text-fg-subtle">run {f.tries}× before</span>}
            </div>
            {f.why && <p className="text-xs text-fg">{f.why}</p>}
            {f.does && <p className="text-xs text-fg-muted">{f.does}.</p>}
            {f.effects && <p className="text-xs text-fg-muted">What it does to the target: {f.effects}.</p>}
          </li>
        ))}
      </ul>
      {pages.length > 0 && (
        <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">
          {proposed.pages_all ? "Every page the rounds found" : `${pages.length} of ${String(proposed.pages_total ?? pages.length)} pages`}
          {": "}
          <span className="font-mono">
            {pages.slice(0, 12).map((p) => p.path).join(", ")}
            {pages.length > 12 ? ` and ${pages.length - 12} more` : ""}
          </span>
        </p>
      )}
      {forms.length > 0 && (
        <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">
          {proposed.forms_all ? "Every form the engine can test" : `${forms.length} of ${String(proposed.forms_total ?? forms.length)} forms`}
          {": "}
          <span className="font-mono">
            {forms.slice(0, 12).map((f) => `${f.method} ${pathOf(f.action)}`).join(", ")}
            {forms.length > 12 ? ` and ${forms.length - 12} more` : ""}
          </span>
        </p>
      )}
      {left.length > 0 && (
        <div>
          <p className="label-mono">Left for a person</p>
          <ul aria-label="Left for a person" className="list-disc pl-4">
            {left.map((x) => (
              <li key={x} className="text-xs text-fg">
                {x}
              </li>
            ))}
          </ul>
        </div>
      )}
      {cannot.length > 0 && (
        <p className="text-xs text-fg-subtle [overflow-wrap:anywhere]">
          Cannot run for this target now: {cannot.map((c) => `${c.title ?? c.family} (${c.reason})`).join("; ")}.
        </p>
      )}
      <p className="text-xs text-fg-subtle">
        Approving plans this round as a scan, which waits for a person's approval before anything is sent.{" "}
        <InfoTip label="About the round designer">
          The designer chooses from a fixed list; every address, parameter and value is the engine's own.
        </InfoTip>
      </p>
    </div>
  );
}

interface ProposedControl {
  framework?: string;
  framework_label?: string;
  control?: string;
  title?: string;
  reason?: string;
}

/** What a compliance mapping proposes, control by control: approving writes
 *  exactly these to the finding, in place of any mapping it has. Each comes
 *  from the built-in catalog; what a model named outside it was dropped before
 *  the proposal was stored, and the count of those is shown. */
function ProposedControls({ proposed }: { proposed: Record<string, unknown> }) {
  const controls = (Array.isArray(proposed.controls) ? proposed.controls : []) as ProposedControl[];
  const dropped = typeof proposed.not_in_catalog === "number" ? proposed.not_in_catalog : 0;
  // The built-in catalog gives one reason for the whole mapping: say it once.
  const reasons = new Set(controls.map((c) => c.reason ?? ""));
  const shared = controls.length > 1 && reasons.size === 1 ? (controls[0]?.reason ?? "") : "";
  return (
    <div className="space-y-2">
      {shared && <p className="text-sm text-fg-muted">{shared}</p>}
      {controls.length === 0 ? (
        <p className="text-sm text-fg-muted">The mapping proposes no control: there is nothing to approve.</p>
      ) : (
        byFramework(controls).map(([framework, items]) => (
          <div key={framework} className="rounded-[var(--radius-md)] border border-border">
            <div className="border-b border-border px-3 py-1.5 text-xs font-medium text-fg">{framework}</div>
            <ul aria-label={framework} className="divide-y divide-border">
              {items.map((c) => (
                <li key={c.control} className="flex flex-wrap gap-x-3 gap-y-0.5 px-3 py-1.5 text-xs">
                  <span className="w-32 shrink-0 font-mono text-fg">{c.control}</span>
                  <span className="min-w-0 flex-1 basis-56">
                    <span className="text-fg">{c.title}</span>
                    {c.reason && !shared && <span className="block text-fg-muted">{c.reason}</span>}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ))
      )}
      {dropped > 0 && (
        <p className="text-xs text-fg-muted">
          {dropped} control{dropped === 1 ? "" : "s"} the model named {dropped === 1 ? "is" : "are"} not in the
          catalog and {dropped === 1 ? "was" : "were"} left out.
        </p>
      )}
      {controls.length > 0 && (
        <p className="text-xs text-fg-subtle">
          Approving replaces the finding's compliance mapping with these. Whether a requirement applies depends on
          the system's scope.
        </p>
      )}
    </div>
  );
}

interface ProposedDisposition {
  function_id?: string;
  disposition?: string;
  data_sensitivity?: string;
  reason?: string;
}

/** What a catalog triage proposes, function by function: approving sets each
 *  one's decision and sensitivity, so every one is named — not counted —
 *  before anyone approves. The proposal carries function ids only; the method
 *  and path come from the catalog it is about. */
function ProposedDispositions({ proposal: p }: { proposal: AiProposal }) {
  const rows = (Array.isArray(p.proposed.dispositions) ? p.proposed.dispositions : []) as ProposedDisposition[];
  const spec = useQuery({
    queryKey: ["spec", p.subject_id],
    queryFn: () => api.get<SpecDocumentDetail>(`/specs/${p.subject_id}`),
    enabled: rows.length > 0,
  });
  if (rows.length === 0) return <p className="text-sm text-fg-muted">The triage proposes no decisions.</p>;
  const functions = new Map(spec.data?.functions.map((fn) => [fn.id, fn]));
  return (
    <div className="space-y-1.5">
      {spec.isError && (
        <p role="alert" className="text-xs text-danger">
          The catalog couldn't be loaded, so the functions are listed by id only: {(spec.error as ApiError).message}
        </p>
      )}
      <div className="max-h-96 overflow-auto rounded-[var(--radius-md)] border border-border">
        <Table framed={false} aria-label="Proposed decisions">
          <Thead>
            <Tr>
              <Th>Function</Th>
              <Th>Decision</Th>
              <Th>Sensitivity</Th>
              <Th>Reason</Th>
            </Tr>
          </Thead>
          <Tbody>
            {rows.map((d, i) => {
              const fn = functions.get(d.function_id ?? "");
              const sensitivity = DATA_SENSITIVITY[d.data_sensitivity as DataSensitivity];
              return (
                <Tr key={d.function_id ?? i}>
                  <Td className="font-mono text-xs [overflow-wrap:anywhere]">
                    {fn ? (
                      <>
                        <span className="text-fg-subtle">{fn.method} </span>
                        <span className="text-fg">{fn.path}</span>
                        {fn.name && <span className="block font-sans text-fg-muted">{fn.name}</span>}
                        {/* A person's decision made since the proposal stands; approving skips these. */}
                        {p.status === "pending" && fn.status !== "pending" && (
                          <span className="block font-sans text-fg-subtle">
                            Already {CATALOG_STATUS[fn.status].label.toLowerCase()}: left as it is
                          </span>
                        )}
                      </>
                    ) : spec.isPending ? (
                      <span className="text-fg-subtle">…</span>
                    ) : (
                      <span className="text-fg-muted">{d.function_id}</span>
                    )}
                  </Td>
                  <Td>
                    <Badge tone={d.disposition === "approve" ? "accent" : "outline"}>
                      {d.disposition === "approve" ? "Approve" : d.disposition === "exclude" ? "Exclude" : String(d.disposition)}
                    </Badge>
                  </Td>
                  <Td className="text-xs text-fg-muted">{sensitivity?.label ?? String(d.data_sensitivity ?? "—")}</Td>
                  <Td className="text-xs [overflow-wrap:anywhere] text-fg-muted">{d.reason || "—"}</Td>
                </Tr>
              );
            })}
          </Tbody>
        </Table>
      </div>
    </div>
  );
}

/** One proposed value, whole. It is a model's output, and approving applies
 *  it: nothing is cut short or counted, and it is shown as text only — never
 *  as markup, and a URL in it is not made a link. */
function ProposedValue({ value }: { value: unknown }) {
  if (value == null || value === "" || (Array.isArray(value) && value.length === 0)) return <>—</>;
  if (Array.isArray(value)) {
    return (
      <ul className="space-y-0.5">
        {value.map((item, i) => (
          <li key={i} className="[overflow-wrap:anywhere]">
            {typeof item === "string" ? item : JSON.stringify(item)}
          </li>
        ))}
      </ul>
    );
  }
  const text = typeof value === "object" ? JSON.stringify(value, null, 2) : String(value);
  if (!isLongValue(value)) return <span className="[overflow-wrap:anywhere]">{text}</span>;
  return (
    <div className="max-h-64 overflow-y-auto rounded-[var(--radius-sm)] bg-bg-subtle px-2 py-1 [overflow-wrap:anywhere] whitespace-pre-wrap">
      {text}
    </div>
  );
}

/** A value that takes the full width: a list, an object, or more than a line of text. */
function isLongValue(value: unknown): boolean {
  if (value !== null && typeof value === "object") return true;
  const text = String(value ?? "");
  return text.length > 80 || text.includes("\n");
}

/** The field of a remediation proposal that approving writes to the finding's
 *  fix note: the first of these that has text (api/app/ai/agents/remediation.py). */
function appliedFixNoteKey(p: AiProposal): string | null {
  if (p.agent !== "remediation") return null;
  return (
    ["permanent_fix", "short_term", "summary"].find((k) => {
      const v = p.proposed[k];
      return typeof v === "string" && v.trim() !== "";
    }) ?? null
  );
}

function redactionTotal(r: Record<string, number>): number {
  return Object.values(r).reduce((a, b) => a + b, 0);
}

function ProposalRow({ proposal: p, canApprove }: { proposal: AiProposal; canApprove: boolean }) {
  const qc = useQueryClient();
  // Approving applies what is proposed, so a proposal that waits for a
  // decision starts open: what it would change is on screen beside Approve.
  const [open, setOpen] = useState(p.status === "pending");
  const fixNoteKey = appliedFixNoteKey(p);
  const Icon = AGENT_ICON[p.agent] ?? Bot;
  const meta = STATUS_META[p.status];
  const redacted = redactionTotal(p.redaction);

  const decide = useMutation({
    mutationFn: (v: { action: "approve" | "reject"; note?: string }) =>
      api.post<AiProposal>(`/ai/proposals/${p.id}/${v.action}`, v.action === "reject" ? { note: v.note ?? "" } : undefined),
    onSuccess: (updated) => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      // The applied change may touch findings/scans/resolutions — refresh broadly.
      for (const key of [["findings"], ["scans"], ["resolutions"], ["ai-status"], ["ai-stats"], ["pentests"]]) {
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
              <RejectButton
                title={p.title}
                loading={decide.isPending && decide.variables?.action === "reject"}
                onReject={(note) => decide.mutate({ action: "reject", note })}
              />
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
          {p.agent === "spec" && <ProposedDispositions proposal={p} />}
          {p.agent === "compliance" && <ProposedControls proposed={p.proposed} />}
          {p.agent === "input_tests" && <ProposedInputTests proposed={p.proposed} />}
          {p.agent === "round_designer" && <ProposedRound proposed={p.proposed} />}
          <dl className="grid grid-cols-1 gap-x-6 gap-y-1.5 sm:grid-cols-2">
            {Object.entries(p.proposed)
              .filter(
                ([k]) =>
                  k !== "rationale" &&
                  !(p.agent === "apk_review" && k === "findings") &&
                  !(p.agent === "spec" && k === "dispositions") &&
                  !(p.agent === "compliance" && (k === "controls" || k === "not_in_catalog")) &&
                  !(p.agent === "input_tests" && k === "inputs") &&
                  !(p.agent === "round_designer" && k !== "notes" && k !== "round"),
              )
              .map(([k, v]) => (
                <div key={k} className={`min-w-0 ${isLongValue(v) ? "sm:col-span-2" : ""}`}>
                  <dt className="label-mono">
                    {k.replace(/_/g, " ")}
                    {k === fixNoteKey && (
                      <span className="font-sans tracking-normal text-fg-muted normal-case">
                        {" "}
                        · approving writes this to the finding's fix note
                      </span>
                    )}
                  </dt>
                  <dd className="font-mono text-xs text-fg">
                    <ProposedValue value={v} />
                  </dd>
                </div>
              ))}
          </dl>
          {p.decision_note && <p className="text-xs text-fg-subtle">Note: {p.decision_note}</p>}
        </div>
      )}
    </div>
  );
}

/** Reasons a reviewer can pick in one click; the note stays free text. */
const REJECT_REASONS = [
  "Not supported by the evidence",
  "The rating is wrong",
  "Already handled another way",
  "Does not apply to this target",
];

/** Rejecting asks why, once. The reason is optional, is kept on the proposal
 *  and goes into the oversight record: what people decline, and why, is how
 *  the agents' prompts and rules get better. */
function RejectButton({ title, loading, onReject }: { title: string; loading: boolean; onReject: (note: string) => void }) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) setNote("");
      }}
    >
      <Button size="sm" variant="danger" loading={loading} onClick={() => setOpen(true)}>
        <X /> Reject
      </Button>
      <DialogContent
        title="Reject this proposal"
        description={`“${title}” will change nothing. A reason is optional; it is kept with the decision.`}
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            <Button
              size="sm"
              variant="danger"
              onClick={() => {
                onReject(note.trim());
                setOpen(false);
                setNote("");
              }}
            >
              Reject proposal
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div role="group" aria-label="Common reasons" className="flex flex-wrap gap-1.5">
            {REJECT_REASONS.map((r) => (
              <Button key={r} size="sm" aria-pressed={note === r} onClick={() => setNote(note === r ? "" : r)}>
                {r}
              </Button>
            ))}
          </div>
          <Field id="ai-reject-note" label="Reason">
            <textarea
              id="ai-reject-note"
              rows={3}
              maxLength={2000}
              className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5")}
              placeholder="What was wrong with it"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
        </div>
      </DialogContent>
    </Dialog>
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
                <dd className="text-sm text-fg">
                  <ProposedValue value={p.proposed[k]} />
                </dd>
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

/** How many findings the proposal dialog offers at once. */
const FINDING_CHOICES = 50;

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
  // A mobile app is not scanned, and a network range's plan is fixed (its
  // hosts, then their services): there is no scan to propose for either.
  return (targets ?? [])
    .filter((t) => t.type !== "mobile_app" && t.type !== "network_range")
    .map((t) => ({ id: t.id, label: t.label || t.hostname }));
}

/* ── New proposal ────────────────────────────────────────────────────────── */

/** How many findings one whole-project request proposes for. */
const BATCH_SIZE = 25;

function batchOutcome(r: AiBatchResult): { title: string; description: string; tone: "success" | "error" | "default" } {
  const n = r.created.length;
  const notes: string[] = [];
  const [firstFailure] = r.failed;
  if (firstFailure) {
    notes.push(
      `${r.failed.length} could not be proposed for (${firstFailure.error}${r.failed.length > 1 ? ", …" : ""}).`,
    );
  }
  if (r.stopped) notes.push(`Stopped early: ${r.stopped}.`);
  if (r.remaining > 0) notes.push(`${r.remaining} more ${r.remaining === 1 ? "finding is" : "findings are"} eligible: run it again for the rest.`);
  if (n > 0) notes.unshift("Each one waits below for its own decision.");
  return {
    title: n === 0 ? "No proposals were generated" : `${n} proposal${n === 1 ? "" : "s"} generated`,
    description: notes.join(" "),
    tone: n > 0 ? "success" : r.failed.length || r.stopped ? "error" : "default",
  };
}

function NewProposalButton({ agents, enabled }: { agents: AiAgent[]; enabled: boolean }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [agent, setAgent] = useState<AgentKind | "">("");
  const [subjectId, setSubjectId] = useState("");
  // One subject, or every eligible finding of a project (agents that can).
  const [scope, setScope] = useState<"one" | "project">("one");
  const [projectId, setProjectId] = useState("");

  const dialogAgents = agents.filter((a) => ["finding", "project", "target"].includes(a.subject_type));
  const selected = dialogAgents.find((a) => a.kind === agent);
  const whole = scope === "project" && !!selected?.batchable;

  // A finding is picked from a search the server runs: the most urgent matches,
  // not every finding there is.
  const [findingSearch, setFindingSearch] = useState("");
  const findingQuery = useDebounced(findingSearch.trim());
  const findingsQ = useQuery({
    queryKey: ["findings", "search", findingQuery, FINDING_CHOICES],
    queryFn: () =>
      api.getPage<FindingRow>(`/findings?q=${encodeURIComponent(findingQuery)}&limit=${FINDING_CHOICES}`),
    enabled: open && !whole && selected?.subject_type === "finding",
    placeholderData: keepPreviousData,
  });
  const projectsQ = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects"), enabled: open });
  const targetsQ = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets"), enabled: open });
  const eligibleQ = useQuery({
    queryKey: ["ai-batch", agent, projectId],
    queryFn: () => api.get<{ eligible: number }>(`/ai/batch?agent=${agent}&project_id=${projectId}`),
    enabled: open && whole && !!projectId,
    staleTime: 0,
  });
  const count = eligibleQ.data?.eligible ?? 0;

  const options = computeOptions(selected, findingsQ.data?.items, projectsQ.data, targetsQ.data);

  const reset = () => {
    setAgent("");
    setSubjectId("");
    setScope("one");
    setProjectId("");
    setFindingSearch("");
  };
  const refresh = () => {
    for (const key of [["ai-proposals"], ["ai-stats"], ["ai-batch"]]) qc.invalidateQueries({ queryKey: key });
  };

  const create = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent, subject_id: subjectId }),
    onSuccess: () => {
      refresh();
      setOpen(false);
      reset();
      toast("Proposal generated", { tone: "success", description: "Review it below, then approve or reject." });
    },
    onError: (e) => toast("Couldn't generate proposal", { tone: "error", description: (e as ApiError).message }),
  });
  const batch = useMutation({
    mutationFn: () =>
      api.post<AiBatchResult>("/ai/batch", { agent, project_id: projectId, limit: BATCH_SIZE }),
    onSuccess: (result) => {
      refresh();
      setOpen(false);
      reset();
      const { title, description, tone } = batchOutcome(result);
      toast(title, { tone, description });
    },
    onError: (e) => toast("Couldn't generate proposals", { tone: "error", description: (e as ApiError).message }),
  });
  const failure = (whole ? batch.error : create.error) as ApiError | null;

  if (!can("ai:propose")) return null;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) { reset(); create.reset(); batch.reset(); }
      }}
    >
      <Button variant="primary" disabled={!enabled} onClick={() => setOpen(true)}>
        <Sparkles /> Propose with AI
      </Button>
      <DialogContent
        className="max-w-[560px]"
        title="Propose with AI"
        description="Pick an agent and a subject. The AI drafts a suggestion; you approve or reject it."
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            {whole ? (
              <Button size="sm" variant="primary" loading={batch.isPending} disabled={!projectId || count === 0} onClick={() => batch.mutate()}>
                {count ? `Propose for ${Math.min(count, BATCH_SIZE)} finding${Math.min(count, BATCH_SIZE) === 1 ? "" : "s"}` : "Generate proposals"}
              </Button>
            ) : (
              <Button size="sm" variant="primary" loading={create.isPending} disabled={!agent || !subjectId} onClick={() => create.mutate()}>
                Generate proposal
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-4">
          <Field id="ai-agent" label="Agent">
            <Select value={agent} onValueChange={(v) => { setAgent(v as AgentKind); setSubjectId(""); setScope("one"); setProjectId(""); }}>
              <SelectTrigger id="ai-agent"><SelectValue placeholder="Choose an agent" /></SelectTrigger>
              <SelectContent>
                {dialogAgents.map((a) => (
                  <SelectItem key={a.kind} value={a.kind} hint={a.description}>{a.title}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          {selected?.batchable && (
            <Segmented<"one" | "project">
              label="Propose for"
              value={scope}
              onChange={(v) => { setScope(v); setSubjectId(""); setProjectId(""); }}
              options={[
                { value: "one", label: "One finding" },
                { value: "project", label: "A whole project" },
              ]}
            />
          )}
          {whole ? (
            <>
              <Field id="ai-batch-project" label="Project">
                <Select value={projectId} onValueChange={setProjectId}>
                  <SelectTrigger id="ai-batch-project"><SelectValue placeholder="Choose a project" /></SelectTrigger>
                  <SelectContent className="max-h-72">
                    {(projectsQ.data ?? []).length === 0 ? (
                      <div className="px-2 py-3 text-center text-xs text-fg-subtle">Nothing available</div>
                    ) : (
                      (projectsQ.data ?? []).map((e) => <SelectItem key={e.id} value={e.id}>{e.name}</SelectItem>)
                    )}
                  </SelectContent>
                </Select>
              </Field>
              {projectId && (
                <p role="status" className="text-sm text-fg-muted">
                  {eligibleQ.isPending
                    ? "Counting the findings…"
                    : eligibleQ.isError
                      ? (eligibleQ.error as ApiError).message
                      : count === 0
                        ? "No finding in this project needs one: each is decided, already has what this agent proposes, or has a proposal waiting."
                        : `${count} open finding${count === 1 ? "" : "s"} would get a proposal${
                            count > BATCH_SIZE ? `; the ${BATCH_SIZE} most severe go first` : ""
                          }. Each proposal waits for its own decision: nothing is approved for you.`}
                </p>
              )}
            </>
          ) : (
            <>
              {selected?.subject_type === "finding" && (
                <SearchInput
                  label="Search findings"
                  placeholder="Search title, CWE, CVE, endpoint, target"
                  value={findingSearch}
                  onChange={(q) => {
                    setFindingSearch(q);
                    setSubjectId("");
                  }}
                />
              )}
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
              {agent && subjectId && <PromptPreview key={`${agent}:${subjectId}`} agent={agent} subjectId={subjectId} />}
            </>
          )}
          {failure && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {failure.message}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
