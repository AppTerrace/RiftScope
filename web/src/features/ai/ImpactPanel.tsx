import { useMutation } from "@tanstack/react-query";
import { Download } from "lucide-react";
import type { ReactNode } from "react";

import { Button, Panel, Segmented } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { downloadText } from "@/lib/csv";
import { toast } from "@/lib/toast";
import type { AiOversightRow, AiStats } from "@/lib/types_ext";

import { minutesLabel, oversightCsv, percent, PERIODS, waitLabel, type Period } from "./impact";

/** What became of the proposals made in the chosen period. Three figures are
 *  counted from what is stored; the time saved is an estimate, and says what
 *  it multiplies. */
export function ImpactPanel({
  stats: s,
  error,
  days,
  onDays,
}: {
  stats: AiStats | undefined;
  error: Error | null;
  days: Period;
  onDays: (d: Period) => void;
}) {
  const decided = s ? s.accepted + s.rejected : 0;
  const tokens = s ? s.input_tokens + s.output_tokens : 0;
  return (
    <Panel>
      {/* PanelHeader's layout, but the controls wrap under the title on a narrow screen. */}
      <header className="flex min-h-10 flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-border px-3.5 py-2">
        <div className="flex min-w-0 items-baseline gap-2.5">
          <span className="label-mono">Impact</span>
          <h2 className="text-sm font-medium text-fg">What the proposals came to</h2>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Segmented<`${Period}`>
            label="Period"
            value={`${days}`}
            onChange={(v) => onDays(Number(v) as Period)}
            options={PERIODS.map((d) => ({ value: `${d}` as `${Period}`, label: `${d} days` }))}
          />
        </div>
      </header>
      {error ? (
        // Not an alert: the console works without its figures.
        <p className="px-3.5 py-3 text-sm text-fg-muted">The figures couldn't be loaded: {error.message}</p>
      ) : (
        // Hairlines between the figures at any column count: the gaps show the border colour.
        <div className="overflow-hidden rounded-b-[var(--radius-lg)]">
          <dl className="grid grid-cols-1 gap-px bg-border sm:grid-cols-2 lg:grid-cols-4">
            <Figure
              label="Accepted by a person"
              value={s && (s.acceptance_rate === null ? "—" : percent(s.acceptance_rate))}
              sub={
                s &&
                (decided === 0
                  ? s.pending
                    ? `${s.pending} waiting for a decision`
                    : "Nothing proposed in this period"
                  : `${s.accepted} of ${decided} decided${s.pending ? ` · ${s.pending} waiting` : ""}`)
              }
            />
            <Figure
              label="Time saved · estimate"
              value={s && (s.minutes_saved ? minutesLabel(s.minutes_saved) : "—")}
              sub={s && "Accepted proposals × the minutes shown on each agent"}
            />
            <Figure
              label="Time to a decision"
              value={s && (s.median_decision_minutes === null ? "—" : waitLabel(s.median_decision_minutes))}
              sub={s && "Median, from proposal to approve or reject"}
            />
            <Figure
              label="Masked before any model"
              value={s && s.masked.toLocaleString("en")}
              sub={
                s &&
                (s.proposed === 0
                  ? "Secrets, credentials and personal data"
                  : s.sent_hosted === 0
                    ? `All ${s.proposed} answered on this installation`
                    : `${s.sent_hosted} of ${s.proposed} answered by a hosted model`)
              }
            />
          </dl>
          {tokens > 0 && s && (
            <p className="border-t border-border px-3.5 py-2 font-mono text-2xs text-fg-subtle">
              Model usage: {s.input_tokens.toLocaleString("en")} tokens in · {s.output_tokens.toLocaleString("en")} out
            </p>
          )}
        </div>
      )}
    </Panel>
  );
}

function Figure({ label, value, sub }: { label: string; value: ReactNode; sub: ReactNode }) {
  return (
    <div className="min-w-0 bg-surface px-3.5 py-3">
      <dt className="label-mono mb-2">{label}</dt>
      <dd className="text-xl font-semibold text-fg tabular-nums">
        {value ?? <span className="text-fg-subtle">—</span>}
      </dd>
      <dd className="mt-1 text-xs text-fg-muted">{sub}</dd>
    </div>
  );
}

/** The record of human oversight for the period, as a spreadsheet: every
 *  proposal with who asked, what answered and where, and who decided, and
 *  every tool call an outside assistant made through agent access. For
 *  whoever reads the audit log. */
export function OversightExport({ days }: { days: Period }) {
  const { can } = useAuth();
  const download = useMutation({
    mutationFn: () => api.get<AiOversightRow[]>(`/ai/oversight?days=${days}`),
    onSuccess: (rows) => {
      if (rows.length === 0) {
        toast("Nothing to export", {
          description: `No proposal was made, no question was asked and no assistant called a tool in the last ${days} days.`,
        });
        return;
      }
      const calls = rows.filter((r) => r.source === "agent_access").length;
      const questions = rows.filter((r) => r.source === "ask").length;
      const proposals = rows.length - calls - questions;
      const parts = [
        `${proposals} proposal${proposals === 1 ? "" : "s"}`,
        ...(questions > 0 ? [`${questions} question${questions === 1 ? "" : "s"} asked`] : []),
        ...(calls > 0 ? [`${calls} tool call${calls === 1 ? "" : "s"} through agent access`] : []),
      ];
      downloadText(`riftscope-ai-oversight-${new Date().toISOString().slice(0, 10)}.csv`, oversightCsv(rows));
      toast("Oversight record exported", {
        tone: "success",
        description: `${parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0]} from the last ${days} days.`,
      });
    },
    onError: (e) => toast("Couldn't export the record", { tone: "error", description: (e as ApiError).message }),
  });
  if (!can("audit:read")) return null;
  return (
    <Button loading={download.isPending} onClick={() => download.mutate()}>
      <Download /> Oversight record
    </Button>
  );
}
