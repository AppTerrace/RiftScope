import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bot,
  Check,
  ChevronDown,
  ClipboardCheck,
  EyeOff,
  FileSearch,
  FileText,
  LibraryBig,
  Lock,
  Radar,
  Route,
  ShieldAlert,
  Smartphone,
  Sparkles,
  Wrench,
  X,
  TextCursorInput,
} from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { percent, type Period } from "./impact";
import { ImpactPanel, OversightExport } from "./ImpactPanel";
import { PromptPreview } from "./PromptPreview";
import { decision, proposes, subjectLink } from "./proposals";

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
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Tbody,
  Td,
  Th,
  Thead,
  Tooltip,
  Tr,
} from "@/components/ui";
import { stamp, waited } from "@/features/admin/when";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { CATALOG_STATUS, DATA_SENSITIVITY, INPUT_TEST } from "@/lib/labels";
import { toast } from "@/lib/toast";
import { useDebounced } from "@/lib/useDebounced";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { byFramework } from "@/features/findings/compliance";
import type {
  AgentKind,
  AiAgent,
  AiAgentStats,
  AiBatchResult,
  AiProposal,
  AiStatus,
  NamedProposal,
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
  design_brief: FileSearch,
};

/** About what an agent card's two lines of description hold. */
const AGENT_LINES = 100;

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

const TABS = ["waiting", "decided", "agents"] as const;
type Tab = (typeof TABS)[number];
const ANY = "any";

/** What a dismissal records: nothing would change, so there is nothing to approve. */
const NO_CHANGE_NOTE = "No change";

/** The oversight page of the propose-only agents: what waits for a decision
 *  first, each proposal named by the object it acts on, with what it would
 *  change; what was decided, with before → after and a rejection's reason;
 *  the agents and what their proposals came to. */
export function AiConsolePage() {
  const { can } = useAuth();
  const canApprove = can("ai:approve");
  const [params, setParams] = useQueryState({ tab: "waiting", agent: ANY, project: ANY });
  const tab = oneOf<Tab>(params.tab, TABS, "waiting");
  const [days, setDays] = useState<Period>(30);

  const statusQ = useQuery({ queryKey: ["ai-status"], queryFn: () => api.get<AiStatus>("/ai") });
  const agentsQ = useQuery({ queryKey: ["ai-agents"], queryFn: () => api.get<AiAgent[]>("/ai/agents") });
  const proposalsQ = useQuery({
    queryKey: ["ai-proposals"],
    queryFn: () => api.get<NamedProposal[]>("/ai/proposals?limit=200"),
  });
  const statsQ = useQuery({
    queryKey: ["ai-stats", days],
    queryFn: () => api.get<import("@/lib/types_ext").AiStats>(`/ai/stats?days=${days}`),
    placeholderData: keepPreviousData,
  });
  const agentStats = useMemo(
    () => new Map((statsQ.data?.agents ?? []).map((a) => [a.kind, a])),
    [statsQ.data],
  );

  const s = statusQ.data;
  const agents = useMemo(() => agentsQ.data ?? [], [agentsQ.data]);
  const all = useMemo(() => proposalsQ.data ?? [], [proposalsQ.data]);
  const agentName = useMemo(() => {
    const titles = new Map(agents.map((a) => [a.kind, a.title]));
    return (kind: AgentKind) => titles.get(kind) ?? kind.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
  }, [agents]);

  // The filters' choices: the agents and projects proposals were made for.
  const projects = useMemo(() => {
    const seen = new Map<string, string>();
    for (const p of all) if (p.project_id) seen.set(p.project_id, p.project_name || "A project");
    return [...seen.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [all]);
  const kinds = useMemo(() => [...new Set(all.map((p) => p.agent))].sort(), [all]);
  const agentFilter = params.agent;
  const projectFilter = params.project;
  const shown = all.filter(
    (p) => (agentFilter === ANY || p.agent === agentFilter) && (projectFilter === ANY || p.project_id === projectFilter),
  );
  // What waits comes first, oldest first; decisions newest first.
  const waiting = shown
    .filter((p) => p.status === "pending")
    .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));
  const decided = shown
    .filter((p) => p.status !== "pending")
    .sort((a, b) => Date.parse(b.reviewed_at ?? b.created_at) - Date.parse(a.reviewed_at ?? a.created_at));
  const allWaiting = all.filter((p) => p.status === "pending");
  const filtered = agentFilter !== ANY || projectFilter !== ANY;

  return (
    <Tabs value={tab} onValueChange={(v) => setParams({ tab: v })}>
      <PageHeader
        title="AI agents"
        info="The agents only propose. A person approves every change before the deterministic engine acts; a rejection is kept with its reason. What a target sends back is passed to a model as data, never as instructions, and evidence is redacted before any model sees it."
        actions={<NewProposalButton agents={agents} enabled={!!s?.enabled && s.mode !== "misconfigured"} />}
      />
      <PageBody className="space-y-4">
        {s?.error && (
          <p className="flex items-start gap-2 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" />
            <span>
              AI is misconfigured: {s.error}
              {can("system:manage") && (
                <>
                  {" "}
                  <Link to="/admin/ai-settings" className="font-medium underline underline-offset-2">
                    AI settings
                  </Link>
                </>
              )}
            </span>
          </p>
        )}
        {s?.models_licensed === false && (
          <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 text-sm text-fg-muted">
            <Lock className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
            <span>Model-backed proposals are not part of this edition: the built-in proposer answers instead.</span>
            <EditionBadge feature="ai.models" />
          </div>
        )}

        <StatusLine
          status={s}
          loading={statusQ.isPending}
          waiting={allWaiting}
          days={days}
          canConfigure={can("system:manage")}
        />

        <div className="flex flex-wrap items-end justify-between gap-2 border-b border-border">
          <TabsList aria-label="AI agents">
            <TabsTrigger value="waiting" count={waiting.length}>
              Waiting
            </TabsTrigger>
            <TabsTrigger value="decided" count={decided.length}>
              Decided
            </TabsTrigger>
            <TabsTrigger value="agents" count={agents.length}>
              Agents
            </TabsTrigger>
          </TabsList>
          {tab !== "agents" && (
            <div className="flex flex-wrap items-center gap-2 pb-1.5">
              <Select value={agentFilter} onValueChange={(v) => setParams({ agent: v })}>
                <SelectTrigger className="w-40" aria-label="Filter by agent">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ANY}>Any agent</SelectItem>
                  {kinds.map((k) => (
                    <SelectItem key={k} value={k}>
                      {agentName(k)}
                    </SelectItem>
                  ))}
                  {agentFilter !== ANY && !kinds.includes(agentFilter as AgentKind) && (
                    <SelectItem value={agentFilter}>{agentName(agentFilter as AgentKind)}</SelectItem>
                  )}
                </SelectContent>
              </Select>
              <Select value={projectFilter} onValueChange={(v) => setParams({ project: v })}>
                <SelectTrigger className="w-48" aria-label="Filter by project">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="max-h-72">
                  <SelectItem value={ANY}>Any project</SelectItem>
                  {projects.map(([id, name]) => (
                    <SelectItem key={id} value={id}>
                      {name}
                    </SelectItem>
                  ))}
                  {projectFilter !== ANY && !projects.some(([id]) => id === projectFilter) && (
                    <SelectItem value={projectFilter}>A project</SelectItem>
                  )}
                </SelectContent>
              </Select>
              {filtered && (
                <Button size="sm" variant="ghost" onClick={() => setParams({ agent: ANY, project: ANY })}>
                  <X /> Clear
                </Button>
              )}
            </div>
          )}
        </div>

        <TabsContent value="waiting">
          <Panel className="overflow-hidden">
            <PanelHeader title={`${waiting.length} waiting`} />
            {proposalsQ.isPending ? (
              <PanelBody>
                <TableSkeleton rows={3} cols={5} />
              </PanelBody>
            ) : proposalsQ.isError ? (
              <ErrorState message={(proposalsQ.error as Error).message} onRetry={() => void proposalsQ.refetch()} />
            ) : waiting.length === 0 ? (
              <EmptyState
                icon={Sparkles}
                title={filtered ? "Nothing waits for these filters" : "Nothing waits for a decision"}
                description={filtered ? undefined : "A proposal appears here when someone asks an agent for one."}
                className="py-10"
              />
            ) : (
              <ProposalTable rows={waiting} agentName={agentName} canApprove={canApprove} waitingList />
            )}
          </Panel>
        </TabsContent>

        <TabsContent value="decided">
          <Panel className="overflow-hidden">
            <PanelHeader title="Decided" />
            {proposalsQ.isPending ? (
              <PanelBody>
                <TableSkeleton rows={3} cols={4} />
              </PanelBody>
            ) : proposalsQ.isError ? (
              <ErrorState message={(proposalsQ.error as Error).message} onRetry={() => void proposalsQ.refetch()} />
            ) : decided.length === 0 ? (
              <EmptyState icon={Sparkles} title="Nothing decided yet" className="py-10" />
            ) : (
              <ProposalTable rows={decided} agentName={agentName} canApprove={canApprove} />
            )}
          </Panel>
        </TabsContent>

        <TabsContent value="agents" className="space-y-4">
          <Panel>
            <PanelHeader title="Agents" />
            {agentsQ.isPending ? (
              <PanelBody>
                <TableSkeleton rows={2} cols={2} />
              </PanelBody>
            ) : (
              <PanelBody className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {agents.map((a) => {
                  const Icon = AGENT_ICON[a.kind] ?? Bot;
                  return (
                    <div key={a.kind} className="flex gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3">
                      <Icon className="mt-0.5 size-4 shrink-0 text-accent-text" />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="text-sm font-medium text-fg">{a.title}</span>
                          <Badge tone="outline">{SUBJECT_LABEL[a.subject_type] ?? a.subject_type}</Badge>
                          {/* Two lines on the card; a longer description is all in the tip. */}
                          {a.description.length > AGENT_LINES && (
                            <InfoTip label={`About ${a.title}`}>{a.description}</InfoTip>
                          )}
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
          <ImpactPanel
            stats={statsQ.data}
            error={statsQ.isError ? (statsQ.error as Error) : null}
            days={days}
            onDays={setDays}
          />
        </TabsContent>
      </PageBody>
    </Tabs>
  );
}

/* ── pieces ──────────────────────────────────────────────────────────────── */

/** Who answers a request for a proposal, and where: "Built-in proposer,
 *  offline", "Claude, hosted", "Llama 3, self-hosted". */
function answeredBy(s: AiStatus): string {
  // The API's label already ends "(hosted)" or "(self-hosted)": say it once.
  const model = s.model_label.replace(/\s*\((?:self-)?hosted\)$/, "");
  if (s.mode === "anthropic") return `${model}, hosted`;
  if (s.mode === "self_hosted") return `${model}, self-hosted${s.air_gapped ? ", air-gapped" : ""}`;
  return `Built-in proposer${s.offline ? ", offline" : ""}`;
}

/** One line for how the AI layer stands: on or off, who answers and where,
 *  what is masked, and what waits. The oversight record is a click away. */
function StatusLine({
  status: s,
  loading,
  waiting,
  days,
  canConfigure,
}: {
  status: AiStatus | undefined;
  loading: boolean;
  waiting: NamedProposal[];
  days: Period;
  /** Whoever manages the system chooses the model: the line leads there. */
  canConfigure: boolean;
}) {
  const oldest = waiting.reduce<string | null>((o, p) => (!o || p.created_at < o ? p.created_at : o), null);
  const answers = s ? answeredBy(s) : "";
  return (
    <Panel aria-label="AI status" className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3.5 py-2.5 text-sm text-fg-muted">
      {loading || !s ? (
        <span className="text-fg-subtle">Reading the AI layer…</span>
      ) : (
        <>
          <Badge tone={!s.enabled || s.mode === "disabled" ? "neutral" : s.mode === "misconfigured" ? "danger" : "accent"}>
            {!s.enabled || s.mode === "disabled" ? "Off" : s.mode === "misconfigured" ? "Misconfigured" : "Propose-only"}
          </Badge>
          <span>{answers}</span>
          {canConfigure && (
            <Link to="/admin/ai-settings" className="text-xs font-medium text-accent-text hover:underline">
              Change
            </Link>
          )}
          <span aria-hidden className="text-fg-subtle">·</span>
          <span className="inline-flex items-center gap-1">
            <EyeOff className="size-3.5 text-fg-subtle" aria-hidden />
            {s.redact_pii ? "Secrets and personal data masked before any model" : "Secrets masked before any model"}
          </span>
          <span aria-hidden className="text-fg-subtle">·</span>
          <span className="text-fg">
            {waiting.length === 0
              ? "Nothing waiting"
              : `${waiting.length} waiting${oldest ? `, oldest ${waited(oldest)}` : ""}`}
          </span>
        </>
      )}
      <span className="ml-auto">
        <OversightExport days={days} />
      </span>
    </Panel>
  );
}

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

/** The table of proposals waiting (agent, what it is about, who asked, how
 *  long it waits, what it proposes, the decision) or decided (agent, what it
 *  is about, the decision, before → after or the reason). A proposal that
 *  waits shows what approving applies beneath its row; a decided one, when
 *  opened. */
function ProposalTable({
  rows,
  agentName,
  canApprove,
  waitingList,
}: {
  rows: NamedProposal[];
  agentName: (k: AgentKind) => string;
  canApprove: boolean;
  waitingList?: boolean;
}) {
  return (
    <Table
      framed={false}
      aria-label={waitingList ? "Waiting proposals" : "Decided proposals"}
      className="@max-2xl:[&_tr>*:nth-child(3)]:hidden"
    >
      <Thead>
        <Tr>
          <Th className="w-32">Agent</Th>
          <Th>About</Th>
          {waitingList ? (
            <>
              <Th>Asked by</Th>
              <Th className="w-24">Waiting</Th>
              <Th>Proposes</Th>
            </>
          ) : (
            <>
              <Th>Decision</Th>
              <Th>Before → after</Th>
            </>
          )}
          <Th className="w-56">
            <span className="sr-only">Decide</span>
          </Th>
        </Tr>
      </Thead>
      <Tbody>
        {rows.map((p) => (
          <ProposalRow key={p.id} proposal={p} agent={agentName(p.agent)} canApprove={canApprove} waitingList={!!waitingList} />
        ))}
      </Tbody>
    </Table>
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


/** What approving a proposal would apply, in full: the agent's own fields,
 *  each shown whole, and the note a decision left. */
function ProposalDetails({ proposal: p }: { proposal: NamedProposal }) {
  const fixNoteKey = appliedFixNoteKey(p);
  const redacted = redactionTotal(p.redaction);
  return (
    <div className="space-y-2 border-l border-border pl-3">
      {p.title && p.subject_name && <p className="text-sm font-medium text-fg">{p.title}</p>}
      {p.summary && <p className="text-sm text-fg-muted">{p.summary}</p>}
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
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-2xs text-fg-subtle">
        <span>
          {p.mode} · {p.model}
        </span>
        {p.note && (
          <Tooltip content={p.note}>
            <span className="text-fg-muted">no model asked</span>
          </Tooltip>
        )}
        {redacted > 0 && (
          <Tooltip content={Object.entries(p.redaction).map(([k, v]) => `${k}: ${v}`).join(", ")}>
            <span className="inline-flex items-center gap-1 text-fg-muted">
              <EyeOff className="size-3" /> {redacted} redacted before model
            </span>
          </Tooltip>
        )}
        <span>
          asked by {p.created_by_name} · {stamp(p.created_at)}
        </span>
        {p.reviewed_by_name && (
          <span>
            decided by {p.reviewed_by_name}
            {p.reviewed_at ? ` · ${stamp(p.reviewed_at)}` : ""}
          </span>
        )}
      </div>
      {p.decision_note && <p className="text-xs text-fg-subtle">Note: {p.decision_note}</p>}
    </div>
  );
}

function ProposalRow({
  proposal: p,
  agent,
  canApprove,
  waitingList,
}: {
  proposal: NamedProposal;
  agent: string;
  canApprove: boolean;
  waitingList: boolean;
}) {
  const qc = useQueryClient();
  // Approving applies what is proposed, so a proposal that waits for a
  // decision starts open: what it would change is on screen beside Approve.
  const [open, setOpen] = useState(p.status === "pending");
  const about = subjectLink(p);
  const pending = p.status === "pending";

  const decide = useMutation({
    mutationFn: (v: { action: "approve" | "reject"; note?: string }) =>
      api.post<AiProposal>(`/ai/proposals/${p.id}/${v.action}`, v.action === "reject" ? { note: v.note ?? "" } : undefined),
    onSuccess: (updated, v) => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      // The applied change may touch findings/scans/resolutions — refresh broadly.
      for (const key of [["findings"], ["scans"], ["resolutions"], ["ai-status"], ["ai-stats"], ["pentests"]]) {
        qc.invalidateQueries({ queryKey: key });
      }
      const name = p.subject_name || p.title;
      if (v.note === NO_CHANGE_NOTE) {
        toast("Dismissed", { description: `${name}: nothing would have changed.` });
      } else if (updated.status === "rejected") {
        toast("Rejected", { description: `${name} stays as it is.` });
      } else {
        toast("Approved", { tone: "success", description: updated.apply_ref ? `${name}: ${updated.apply_ref}` : name });
      }
    },
    onError: (e) => toast("Couldn't record the decision", { tone: "error", description: (e as ApiError).message }),
  });
  const { who, reason } = decision(p);

  return (
    <Fragment>
      <Tr className={cn("align-top", open && "[&>td]:border-b-0")}>
        <Td>
          <Badge tone="outline">{agent}</Badge>
        </Td>
        <Td className="min-w-0">
          {about.to ? (
            <Link to={about.to} className="font-medium text-fg [overflow-wrap:anywhere] hover:underline">
              {about.name}
            </Link>
          ) : (
            <span className="font-medium text-fg [overflow-wrap:anywhere]">{about.name}</span>
          )}
          <div className="text-xs text-fg-subtle">{about.context}</div>
        </Td>
        {waitingList ? (
          <>
            <Td className="text-fg-muted">{p.created_by_name}</Td>
            <Td>
              <span title={stamp(p.created_at)} className="font-mono text-xs text-fg-muted tabular-nums">
                {waited(p.created_at)}
              </span>
            </Td>
            <Td className={cn("[overflow-wrap:anywhere]", p.no_change ? "text-fg-subtle" : "text-fg")}>{proposes(p)}</Td>
          </>
        ) : (
          <>
            <Td>
              <StatusDot tone={p.status === "rejected" ? "danger" : "accent"} label={who} />
              {p.reviewed_at && <div className="font-mono text-2xs text-fg-subtle">{stamp(p.reviewed_at)}</div>}
            </Td>
            <Td className="text-fg [overflow-wrap:anywhere]">{reason || proposes(p)}</Td>
          </>
        )}
        <Td>
          <div className="flex flex-wrap items-center justify-end gap-1.5">
            <button
              type="button"
              onClick={() => setOpen((o) => !o)}
              aria-expanded={open}
              className="grid size-7 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:bg-surface-hover hover:text-fg"
              aria-label={open ? "Hide details" : "Show details"}
            >
              <ChevronDown className={`size-4 transition-transform ${open ? "rotate-180" : ""}`} />
            </button>
            {pending && canApprove && p.no_change && (
              <Button
                size="sm"
                loading={decide.isPending}
                onClick={() => decide.mutate({ action: "reject", note: NO_CHANGE_NOTE })}
              >
                Dismiss
              </Button>
            )}
            {pending && canApprove && !p.no_change && (
              <>
                <RejectButton
                  title={p.subject_name || p.title}
                  loading={decide.isPending && decide.variables?.action === "reject"}
                  onReject={(note) => decide.mutate({ action: "reject", note })}
                />
                <Button
                  size="sm"
                  variant="primary"
                  loading={decide.isPending && decide.variables?.action === "approve"}
                  onClick={() => decide.mutate({ action: "approve" })}
                >
                  <Check /> Approve
                </Button>
              </>
            )}
            <PromoteToLibrary proposal={p} />
          </div>
        </Td>
      </Tr>
      {open && (
        <Tr className="[tbody_&]:hover:bg-transparent">
          <Td colSpan={6} className="pt-0 pb-3">
            <ProposalDetails proposal={p} />
          </Td>
        </Tr>
      )}
    </Fragment>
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
  if (n > 0) notes.unshift("Each one waits under Waiting for its own decision.");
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
      toast("Proposal generated", { tone: "success", description: "It waits under Waiting for a decision." });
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
