import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { CircleCheck, EyeOff, Lock, ShieldAlert, Sparkles, X } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { AgentsPanel } from "./AgentsPanel";
import { type Period } from "./impact";
import { isHosted } from "./levels";
import { ImpactPanel, OversightExport } from "./ImpactPanel";
import { NewProposalButton } from "./NewProposalDialog";
import { DecidedRow, WaitingCard } from "./ProposalCard";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Panel,
  PanelBody,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Skeleton,
  TableSkeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { waited } from "@/features/admin/when";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { api } from "@/lib/api";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import type { AgentKind, AiAgent, AiStats, AiStatus, NamedProposal } from "@/lib/types_ext";

const TABS = ["waiting", "decided", "agents"] as const;
type Tab = (typeof TABS)[number];
const ANY = "any";

/** The oversight page of the propose-only agents: what waits for a decision
 *  first, oldest first, each proposal a card that says what it is about, what
 *  approving would change and what it does, with all of it on screen above
 *  Approve; what was decided, with who decided and why a proposal was
 *  rejected; the agents and what their proposals came to. */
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
    queryFn: () => api.get<AiStats>(`/ai/stats?days=${days}`),
    placeholderData: keepPreviousData,
  });
  const agentStats = useMemo(
    () => new Map((statsQ.data?.agents ?? []).map((a) => [a.kind as string, a])),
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
  const filtered = agentFilter !== ANY || projectFilter !== ANY;
  const loaded = !proposalsQ.isPending;
  const oldest = waiting[0] ? waited(waiting[0].created_at) : null;

  return (
    <Tabs value={tab} onValueChange={(v) => setParams({ tab: v })}>
      <PageHeader
        title="AI agents"
        info="The agents only propose. A person approves every change before the deterministic engine acts; a rejection is kept with its reason. What a target sends back is passed to a model as data, never as instructions, and evidence is redacted before any model sees it."
        description={<StatusLine status={s} loading={statusQ.isPending} canConfigure={can("system:manage")} />}
        actions={
          <>
            <OversightExport days={days} />
            <NewProposalButton agents={agents} enabled={!!s?.enabled && s.mode !== "misconfigured"} />
          </>
        }
      >
        <TabsList aria-label="AI agents">
          <TabsTrigger value="waiting" count={loaded ? waiting.length : undefined}>
            Waiting
          </TabsTrigger>
          <TabsTrigger value="decided" count={loaded ? decided.length : undefined}>
            Decided
          </TabsTrigger>
          <TabsTrigger value="agents" count={agentsQ.isPending ? undefined : agents.length}>
            Agents
          </TabsTrigger>
        </TabsList>
      </PageHeader>
      <PageBody className="space-y-4">
        {s?.error && (
          <p role="alert" className="flex items-start gap-2 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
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

        {/* Filters for lists that have something to filter, or a filter to clear. */}
        {tab !== "agents" && (all.length > 0 || filtered) && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="min-w-0 flex-1 sm:w-44 sm:flex-none">
              <Select value={agentFilter} onValueChange={(v) => setParams({ agent: v })}>
                <SelectTrigger aria-label="Filter by agent">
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
            </div>
            <div className="min-w-0 flex-1 sm:w-56 sm:flex-none">
              <Select value={projectFilter} onValueChange={(v) => setParams({ project: v })}>
                <SelectTrigger aria-label="Filter by project">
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
            </div>
            {filtered && (
              <Button size="sm" variant="ghost" onClick={() => setParams({ agent: ANY, project: ANY })}>
                <X /> Clear
              </Button>
            )}
            {(tab === "decided" ? decided : waiting).length > 0 && (
              <p className="basis-full text-xs text-fg-muted sm:ml-auto sm:basis-auto">
                {tab === "decided"
                  ? "Newest first"
                  : oldest && oldest !== "just now"
                    ? `Oldest first · the oldest has waited ${oldest}`
                    : "Oldest first"}
              </p>
            )}
          </div>
        )}

        <TabsContent value="waiting">
          {proposalsQ.isPending ? (
            <div role="status" aria-label="Loading" className="space-y-3">
              {[0, 1].map((n) => (
                <Skeleton key={n} className="h-44 rounded-[var(--radius-lg)]" />
              ))}
            </div>
          ) : proposalsQ.isError ? (
            <Panel>
              <ErrorState message={(proposalsQ.error as Error).message} onRetry={() => void proposalsQ.refetch()} />
            </Panel>
          ) : waiting.length === 0 ? (
            <Panel>
              <EmptyState
                icon={CircleCheck}
                title={filtered ? "Nothing waits for these filters" : "Nothing waits for a decision"}
                description={filtered ? undefined : "A proposal appears here when someone asks an agent for one."}
                className="py-10"
              />
            </Panel>
          ) : (
            <ul aria-label="Waiting proposals" className="space-y-3">
              {waiting.map((p) => (
                <li key={p.id}>
                  <WaitingCard proposal={p} agent={agentName(p.agent)} canApprove={canApprove} />
                </li>
              ))}
            </ul>
          )}
        </TabsContent>

        <TabsContent value="decided">
          <Panel className="overflow-hidden">
            {proposalsQ.isPending ? (
              <PanelBody>
                <TableSkeleton rows={3} cols={3} />
              </PanelBody>
            ) : proposalsQ.isError ? (
              <ErrorState message={(proposalsQ.error as Error).message} onRetry={() => void proposalsQ.refetch()} />
            ) : decided.length === 0 ? (
              <EmptyState
                icon={Sparkles}
                title={filtered ? "Nothing decided for these filters" : "Nothing decided yet"}
                className="py-10"
              />
            ) : (
              <ul aria-label="Decided proposals" className="divide-y divide-border">
                {decided.map((p) => (
                  <li key={p.id}>
                    <DecidedRow proposal={p} agent={agentName(p.agent)} />
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </TabsContent>

        <TabsContent value="agents" className="space-y-4">
          <ImpactPanel
            stats={statsQ.data}
            error={statsQ.isError ? (statsQ.error as Error) : null}
            days={days}
            onDays={setDays}
          />
          <AgentsPanel agents={agents} stats={agentStats} days={days} loading={agentsQ.isPending} />
        </TabsContent>
      </PageBody>
    </Tabs>
  );
}

/** Who answers a request for a proposal, and where: "Built-in proposer,
 *  offline", "a model's name, hosted", "Llama 3, self-hosted". */
function answeredBy(s: AiStatus): string {
  // The API's label already ends "(hosted)" or "(self-hosted)": say it once.
  const model = s.model_label.replace(/\s*\((?:self-)?hosted\)$/, "");
  if (isHosted(s.mode)) return `${model}, hosted`;
  if (s.mode === "self_hosted") return `${model}, self-hosted${s.air_gapped ? ", air-gapped" : ""}`;
  return `Built-in proposer${s.offline ? ", offline" : ""}`;
}

/** How the AI layer stands, under the page title: on or off, who answers and
 *  where, and what is masked before any model. */
function StatusLine({
  status: s,
  loading,
  canConfigure,
}: {
  status: AiStatus | undefined;
  loading: boolean;
  /** Whoever manages the system chooses the model: the line leads there. */
  canConfigure: boolean;
}) {
  if (loading || !s) return <span className="text-fg-subtle">Reading the AI layer…</span>;
  const off = !s.enabled || s.mode === "disabled";
  const broken = s.mode === "misconfigured";
  return (
    <span role="group" aria-label="AI status" className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <Badge tone={off ? "neutral" : broken ? "danger" : "accent"}>{off ? "Off" : broken ? "Misconfigured" : "Propose-only"}</Badge>
      <span className="text-fg">{answeredBy(s)}</span>
      {canConfigure && (
        <Link to="/admin/ai-settings" className="text-xs font-medium text-accent-text hover:underline">
          Change
        </Link>
      )}
      <span className="inline-flex items-center gap-1 sm:ml-1">
        <EyeOff className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
        {s.redact_pii ? "Secrets and personal data masked before any model" : "Secrets masked before any model"}
      </span>
    </span>
  );
}
