import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { EmptyState, ErrorState, InfoTip, Panel, PanelHeader, TableSkeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { absoluteTime, calendarDate, dateTime } from "@/lib/format";
import { scanPath } from "@/lib/nav";
import type { Finding, RunRef } from "@/lib/types";
import { describe, statusName } from "./history";
import { runLabel, sightings } from "./lifecycle";
import { useFindingHistory } from "./useFindingActions";
import { toolName } from "./work";

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-2">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

/** The signed statement of the acceptance that stands, for those who may
 *  accept a risk. Behind a tip: it is wanted when the acceptance is handed
 *  to the client or shown to an assessor, not while reading the finding. */
function AcceptanceRecord({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  if (!can("findings:accept_risk")) return null;
  return (
    <InfoTip label="Record of this risk acceptance" title="Record of this acceptance" align="end">
      <p className="text-xs text-fg-muted">
        <a
          className="font-medium text-fg underline underline-offset-2"
          href={`/api/findings/${f.id}/risk-acceptance/record`}
          download={`risk-acceptance-${f.id}.json`}
        >
          Signed statement
        </a>
        : this installation's signed statement of who accepted this risk, on whose behalf as stated, until when
        and why, with the audit entry that recorded it. It is checked the way a report's signed manifest is.
      </p>
      <p className="mt-2 text-xs text-fg-muted">
        It says what was recorded here. It is not the client's own signature: have the client sign their
        acceptance and keep that document with it.
      </p>
    </InfoTip>
  );
}

/** A run, linked to its page for those who can open it. */
function RunName({ run }: { run: RunRef }) {
  const { can } = useAuth();
  return can("targets:read") ? (
    <Link to={scanPath(run.scan_id)} className="text-fg underline-offset-2 hover:underline">
      {runLabel(run)}
    </Link>
  ) : (
    <>{runLabel(run)}</>
  );
}

/** The finding's history: who changed what and when, for anyone who may read
 *  the finding, and the facts of its life that it carries itself. */
export function FindingHistory({ finding: f }: { finding: Finding }) {
  const history = useFindingHistory(f.id);
  const entries = history.data ?? [];

  return (
    <div className="space-y-4">
      <Panel aria-label="Changes" className="overflow-hidden">
        <PanelHeader title="Changes" />
        {history.isPending ? (
          <TableSkeleton rows={3} cols={2} />
        ) : history.isError ? (
          <ErrorState message={(history.error as Error).message} onRetry={() => void history.refetch()} />
        ) : entries.length === 0 ? (
          <EmptyState title="No changes recorded" description="Nobody has changed this finding yet." />
        ) : (
          <ol className="divide-y divide-border">
            {entries.map((e) => {
              const { title, detail } = describe(e);
              return (
                <li key={e.id} className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 px-3.5 py-2.5">
                  <span className="min-w-0">
                    <span className="text-sm text-fg">{title}</span>
                    {detail && <span className="block text-xs break-words text-fg-muted">{detail}</span>}
                  </span>
                  <span className="text-xs text-fg-muted" title={absoluteTime(e.created_at)}>
                    {e.actor_name || "RiftScope"} · {dateTime(e.created_at)}
                  </span>
                </li>
              );
            })}
          </ol>
        )}
      </Panel>
      <Panel aria-label="Lifecycle">
        <PanelHeader title="Lifecycle" />
        <dl className="divide-y divide-border px-3.5 text-sm">
          {/* A scan's finding was added when its run reported it: First found says when. */}
          {(f.is_manual || !f.found_by) && (
            <Fact
              label={
                f.source_tool ? `Imported from ${toolName(f.source_tool)}` : f.is_manual ? "Recorded by hand" : "Added"
              }
            >
              {dateTime(f.created_at)}
            </Fact>
          )}
          {f.found_by && (
            <Fact label="First found">
              <RunName run={f.found_by} />
              {f.found_by.finished_at && ` · ${dateTime(f.found_by.finished_at)}`}
            </Fact>
          )}
          {f.last_seen_by && f.last_seen_by.scan_id !== f.found_by?.scan_id && (
            <Fact label="Last reported by">
              <RunName run={f.last_seen_by} />
              {f.last_seen_by.finished_at && ` · ${dateTime(f.last_seen_by.finished_at)}`}
            </Fact>
          )}
          <Fact label="Seen">{sightings(f, dateTime)}</Fact>
          {f.last_retest_at && (
            <Fact label="Last retest">
              {dateTime(f.last_retest_at)}
              {f.retest_reproduced !== null && ` · ${f.retest_reproduced ? "still present" : "not reproduced"}`}
            </Fact>
          )}
          <Fact label="Status">{statusName(f.status)}</Fact>
          {f.status === "risk_accepted" && f.risk_accepted_until && (
            <Fact label="Risk accepted until">
              <span className="inline-flex items-center gap-1.5">
                {calendarDate(f.risk_accepted_until)}
                <AcceptanceRecord finding={f} />
              </span>
            </Fact>
          )}
        </dl>
      </Panel>
    </div>
  );
}
