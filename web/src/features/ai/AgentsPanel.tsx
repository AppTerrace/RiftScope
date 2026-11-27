/* The agents, and what each one's proposals came to in the period chosen
   above them: how many it made, how many a person accepted, how many wait,
   and the minutes one accepted proposal is counted as saving. */
import { Bot } from "lucide-react";

import { InfoTip, Panel, PanelBody, PanelHeader, Table, TableSkeleton, Tbody, Td, Th, Thead, Tr } from "@/components/ui";
import type { AiAgent, AiAgentStats } from "@/lib/types_ext";

import { percent } from "./impact";
import { AGENT_ICON } from "./agentIcons";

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

/** About what two lines of an agent's description hold; a longer one is all in its tip. */
const TWO_LINES = 100;

export function AgentsPanel({
  agents,
  stats,
  days,
  loading,
}: {
  agents: AiAgent[];
  /** Each agent's figures for the period; empty when they could not be read. */
  stats: Map<string, AiAgentStats>;
  days: number;
  loading: boolean;
}) {
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Agents"
        info="Each agent proposes one kind of change; a person approves or rejects every proposal. Accepted is the share of decided proposals a person approved. Saves each is the minutes of a person's work one accepted proposal is counted as, which the time-saved estimate multiplies."
        actions={<span className="text-xs text-fg-muted">Last {days} days</span>}
      />
      {loading ? (
        <PanelBody>
          <TableSkeleton rows={3} cols={5} />
        </PanelBody>
      ) : (
        <Table
          framed={false}
          aria-label="Agents"
          className="@max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(5)]:hidden"
        >
          <Thead>
            <Tr>
              <Th>Agent</Th>
              <Th>Works on</Th>
              <Th className="text-right">Proposed</Th>
              <Th className="text-right">Accepted</Th>
              <Th className="text-right">Waiting</Th>
              <Th className="text-right">Saves each</Th>
            </Tr>
          </Thead>
          <Tbody>
            {agents.map((a) => (
              <AgentRow key={a.kind} agent={a} stats={stats.get(a.kind)} />
            ))}
          </Tbody>
        </Table>
      )}
    </Panel>
  );
}

const none = <span className="text-fg-subtle">—</span>;

function AgentRow({ agent: a, stats: s }: { agent: AiAgent; stats: AiAgentStats | undefined }) {
  const Icon = AGENT_ICON[a.kind] ?? Bot;
  const minutes = s?.minutes_each || a.minutes_saved;
  const decided = s ? s.accepted + s.rejected : 0;
  return (
    <Tr className="align-top">
      <Td className="py-2.5">
        <div className="flex min-w-0 items-start gap-2.5">
          <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-accent-text" />
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="font-medium text-fg">{a.title}</span>
              {a.description.length > TWO_LINES && <InfoTip label={`About ${a.title}`}>{a.description}</InfoTip>}
            </div>
            <p className="line-clamp-2 max-w-prose text-xs text-fg-muted">{a.description}</p>
          </div>
        </div>
      </Td>
      <Td className="py-2.5 text-fg-muted">{SUBJECT_LABEL[a.subject_type] ?? a.subject_type}</Td>
      <Td className="py-2.5 text-right tabular-nums">{s ? s.proposed : none}</Td>
      <Td className="py-2.5 text-right tabular-nums">
        {s?.acceptance_rate == null ? none : <span title={`${s.accepted} of ${decided} decided`}>{percent(s.acceptance_rate)}</span>}
      </Td>
      <Td className="py-2.5 text-right tabular-nums">{s?.pending ? s.pending : none}</Td>
      <Td className="py-2.5 text-right whitespace-nowrap text-fg-muted tabular-nums">{minutes ? `${minutes} min` : none}</Td>
    </Tr>
  );
}
