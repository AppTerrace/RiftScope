import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ListChecks } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  InfoTip,
  Panel,
  PanelHeader,
  SeverityBadge,
  TableSkeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { RetestDialog } from "@/features/findings/RetestDialog";
import { RETEST_KIND } from "@/features/findings/retests";
import { RunDetails } from "@/features/scans/RunDetails";
import { api, type ApiError } from "@/lib/api";
import { absoluteTime, dateTime } from "@/lib/format";
import { scanPath } from "@/lib/nav";
import { toast } from "@/lib/toast";
import { useNow } from "@/lib/useNow";
import {
  ROUND_STATE,
  STATE_ORDER,
  projectRoundsKey,
  roundKey,
  roundProgress,
  roundScope,
  useProjectRounds,
  useRound,
  type RetestRound,
  type RetestRoundItem,
  type RetestRoundRow,
} from "./rounds";
import { StartRoundDialog } from "./StartRoundDialog";

/** A running item older than this, with nothing changed, was left by a
 *  service that restarted: the round can be taken up again. */
const STALE_MS = 5 * 60_000;

/** The project's retest rounds: start one, follow it, read what became of
 *  each finding. One round at a time is open in place of the list. */
export function RetestRoundsPanel({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const [open, setOpen] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  if (open) return <RoundView roundId={open} onBack={() => setOpen(null)} />;
  return (
    <>
      <RoundList
        projectId={projectId}
        onOpen={setOpen}
        onStart={can("scans:run") ? () => setStarting(true) : undefined}
      />
      {starting && (
        <StartRoundDialog
          projectId={projectId}
          onClose={() => setStarting(false)}
          onStarted={(round) => {
            setStarting(false);
            setOpen(round.id);
          }}
        />
      )}
    </>
  );
}

function StateCounts({ counts }: { counts: RetestRoundRow["counts"] }) {
  return (
    <span className="flex flex-wrap gap-1">
      {STATE_ORDER.filter((s) => counts[s]).map((s) => (
        <Badge key={s} tone={ROUND_STATE[s].tone}>
          {ROUND_STATE[s].label} {counts[s]?.toLocaleString()}
        </Badge>
      ))}
    </span>
  );
}

function RoundList({
  projectId,
  onOpen,
  onStart,
}: {
  projectId: string;
  onOpen: (id: string) => void;
  onStart?: () => void;
}) {
  const rounds = useProjectRounds(projectId);
  const rows = rounds.data ?? [];
  return (
    <Panel aria-label="Retest rounds" className="overflow-hidden">
      <PanelHeader
        title="Retest rounds"
        info={
          <>
            <p>A retest round looks again at the findings chosen: by default those whose fix is claimed.</p>
            <p>
              The engine retests what it can by itself, one finding after the other. A finding found by changing the
              target gets a retest plan, which waits for approval. One only a person can retest is listed as theirs.
            </p>
          </>
        }
        actions={
          onStart && (
            <Button size="sm" variant="primary" onClick={onStart}>
              <ListChecks /> Start a round
            </Button>
          )
        }
      />
      {rounds.isPending ? (
        <TableSkeleton rows={3} cols={3} />
      ) : rounds.isError ? (
        <ErrorState message={(rounds.error as Error).message} onRetry={() => void rounds.refetch()} />
      ) : rows.length === 0 ? (
        <EmptyState title="No retest round yet" description="Start one when fixes are claimed." />
      ) : (
        <ul className="divide-y divide-border">
          {rows.map((r) => (
            <li key={r.id}>
              <button
                type="button"
                onClick={() => onOpen(r.id)}
                className="flex w-full flex-wrap items-center justify-between gap-x-4 gap-y-1.5 px-3.5 py-2.5 text-left hover:bg-surface-hover"
              >
                <span className="min-w-0 space-y-0.5">
                  <span className="block text-sm font-medium text-fg">{r.name || "Retest round"}</span>
                  <span className="block text-xs text-fg-muted">
                    {roundScope(r)} · {roundProgress(r)}
                  </span>
                </span>
                <span className="flex flex-col items-end gap-1">
                  <StateCounts counts={r.counts} />
                  <span className="text-xs text-fg-muted" title={absoluteTime(r.created_at)}>
                    {r.started_by_name ? `${r.started_by_name} · ` : ""}
                    {dateTime(r.created_at)}
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/** One round: who started it and when, how far it has come, and per finding
 *  who retests it and where that stands. Why a finding is a person's is
 *  behind an ⓘ; why a retest gave no verdict is a run's own words, for whoever
 *  runs the installation. */
function RoundView({ roundId, onBack }: { roundId: string; onBack: () => void }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const round = useRound(roundId);
  const now = useNow(true, 30_000);
  const [recording, setRecording] = useState<RetestRoundItem | null>(null);
  const resume = useMutation({
    mutationFn: () => api.post<RetestRound>(`/retest-rounds/${roundId}/resume`, {}),
    onSuccess: (r) => {
      qc.setQueryData(roundKey(roundId), r);
      void qc.invalidateQueries({ queryKey: projectRoundsKey(r.project_id) });
      toast("Round started", { tone: "success" });
    },
    onError: (e) => toast("Couldn't start the round", { tone: "error", description: (e as ApiError).message }),
  });

  const back = (
    <Button size="sm" variant="ghost" onClick={onBack}>
      <ArrowLeft /> Rounds
    </Button>
  );
  if (round.isPending) {
    return (
      <Panel aria-label="Retest round">
        <PanelHeader title="Retest round" actions={back} />
        <TableSkeleton rows={4} cols={4} />
      </Panel>
    );
  }
  if (round.isError) {
    return (
      <Panel aria-label="Retest round">
        <PanelHeader title="Retest round" actions={back} />
        <ErrorState message={(round.error as Error).message} onRetry={() => void round.refetch()} />
      </Panel>
    );
  }
  const r = round.data;
  // What the engine stopped short of: given up (no retest on record), or
  // left running by a service that restarted.
  const leftOver = r.items.some(
    (i) =>
      i.kind === "engine" &&
      ((i.state === "inconclusive" && !i.retest) ||
        (i.state === "running" && !!i.updated_at && now - Date.parse(i.updated_at) > STALE_MS)),
  );
  return (
    <Panel aria-label="Retest round" className="overflow-hidden">
      <PanelHeader
        eyebrow="Retest round"
        title={r.name || "Retest round"}
        actions={
          <span className="flex items-center gap-2">
            {r.awaiting_approval && can("scans:run") ? (
              <Button size="sm" loading={resume.isPending} onClick={() => resume.mutate()}>
                Approve and start
              </Button>
            ) : (
              leftOver &&
              can("scans:run") && (
                <Button size="sm" loading={resume.isPending} onClick={() => resume.mutate()}>
                  Take up again
                </Button>
              )
            )}
            {back}
          </span>
        }
      />
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
        <span className="space-y-0.5 text-xs text-fg-muted">
          <span className="block">
            {roundScope(r)} · {roundProgress(r)}
          </span>
          <span className="block" title={absoluteTime(r.created_at)}>
            Started {r.started_by_name ? `by ${r.started_by_name} ` : ""}
            {dateTime(r.created_at)}
            {r.ended_at && ` · ended ${dateTime(r.ended_at)}`}
          </span>
        </span>
        <StateCounts counts={r.counts} />
      </div>
      <ul aria-label="Findings of the round" className="divide-y divide-border">
        {r.items.map((item) => (
          <RoundItem
            key={item.finding_id}
            item={item}
            onRecord={can("findings:triage") ? () => setRecording(item) : undefined}
          />
        ))}
      </ul>
      {recording && (
        <RetestDialog
          finding={{ id: recording.finding_id, title: recording.title, title_override: "", status: recording.status_now }}
          roundId={r.id}
          onClose={() => {
            setRecording(null);
            void qc.invalidateQueries({ queryKey: roundKey(roundId) });
          }}
        />
      )}
    </Panel>
  );
}

function RoundItem({ item, onRecord }: { item: RetestRoundItem; onRecord?: () => void }) {
  const { can } = useAuth();
  const state = ROUND_STATE[item.state];
  // Why it is a person's, or why the round could not get to it: RiftScope's
  // own words about the round. Why a retest that ran gave no verdict: the
  // run's, for whoever runs the installation.
  const explained = item.reason && !item.retest;
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 px-3.5 py-2.5">
      <span className="flex min-w-0 items-center gap-2">
        <SeverityBadge severity={item.severity} />
        <span className="min-w-0">
          <Link
            to={`/findings/${item.finding_id}`}
            className="block truncate text-sm text-fg underline-offset-2 hover:underline"
          >
            {item.title}
          </Link>
          <span className="block truncate text-xs text-fg-muted">
            {[item.target_label, item.endpoint, RETEST_KIND[item.kind]].filter(Boolean).join(" · ")}
          </span>
        </span>
      </span>
      <span className="flex shrink-0 items-center gap-2">
        <span className="inline-flex items-center">
          <Badge tone={state.tone}>{state.label}</Badge>
          {explained && (
            <InfoTip label={`About ${state.label.toLowerCase()}`} align="end">
              {item.reason}
            </InfoTip>
          )}
          {!explained && item.retest && item.state === "inconclusive" && (
            <RunDetails about="this retest" notes={item.reason ? [item.reason] : []} />
          )}
        </span>
        {item.state === "needs_plan" && item.scan_id && can("targets:read") && (
          <Link to={scanPath(item.scan_id)} className="text-xs text-accent-text underline-offset-2 hover:underline">
            Open the plan
          </Link>
        )}
        {onRecord && (item.state === "needs_person" || item.state === "inconclusive") && (
          <Button size="sm" onClick={onRecord}>
            Record retest…
          </Button>
        )}
      </span>
    </li>
  );
}
