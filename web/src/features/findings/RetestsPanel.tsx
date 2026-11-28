import { Paperclip } from "lucide-react";
import { Link } from "react-router-dom";

import { Badge, ErrorState, Panel, PanelHeader, TableSkeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { RunDetails } from "@/features/scans/RunDetails";
import { absoluteTime, dateTime } from "@/lib/format";
import { scanPath } from "@/lib/nav";
import type { Finding } from "@/lib/types";
import { OUTCOME, RETEST_KIND, useFindingRetests, type RetestRecord } from "./retests";
import { attachmentPath, fileSize } from "./work";

/** The finding's retests on record, newest first: the engine's, a plan's and
 *  a person's — what each came to, who did it or started it and when, a
 *  person's own words and the files that are their evidence. Why an engine's
 *  or a plan's retest gave no verdict is a run's own words: for whoever runs
 *  the installation, behind an ⓘ. Nothing on record: no panel. */
export function RetestsPanel({ finding: f }: { finding: Finding }) {
  const retests = useFindingRetests(f.id);
  const rows = retests.data ?? [];
  if (retests.isPending) {
    return (
      <Panel aria-label="Retests" className="overflow-hidden">
        <PanelHeader title="Retests" />
        <TableSkeleton rows={2} cols={2} />
      </Panel>
    );
  }
  if (retests.isError) {
    return (
      <Panel aria-label="Retests">
        <PanelHeader title="Retests" />
        <ErrorState message={(retests.error as Error).message} onRetry={() => void retests.refetch()} />
      </Panel>
    );
  }
  if (rows.length === 0) return null;
  return (
    <Panel aria-label="Retests" className="overflow-hidden">
      <PanelHeader
        title="Retests"
        info={
          <>
            <p>Every retest of this finding on record.</p>
            <p>
              Engine: its check run again. Plan: a scan a person approved, aimed at where the finding was found. By
              hand: a retest a person did and recorded, with its files.
            </p>
          </>
        }
        actions={<span className="text-xs text-fg-muted tabular-nums">{rows.length}</span>}
      />
      <ol className="divide-y divide-border">
        {rows.map((r) => (
          <RetestRow key={r.id} record={r} />
        ))}
      </ol>
    </Panel>
  );
}

function RetestRow({ record: r }: { record: RetestRecord }) {
  const { can } = useAuth();
  const when = r.finished_at ?? r.created_at;
  return (
    <li className="space-y-1.5 px-3.5 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <span className="flex min-w-0 items-center gap-1.5">
          {r.outcome ? (
            <Badge tone={OUTCOME[r.outcome].tone}>{OUTCOME[r.outcome].label}</Badge>
          ) : (
            <Badge tone="outline">Under way</Badge>
          )}
          <span className="text-sm text-fg">{RETEST_KIND[r.kind]}</span>
          {r.kind !== "person" && r.outcome === "inconclusive" && (
            <RunDetails about="this retest" notes={r.note ? [r.note] : []} />
          )}
          {r.kind === "plan" && r.scan_id && can("targets:read") && (
            <Link to={scanPath(r.scan_id)} className="text-xs text-accent-text underline-offset-2 hover:underline">
              Open the plan
            </Link>
          )}
        </span>
        <span className="text-xs text-fg-muted" title={absoluteTime(when)}>
          {/* A client viewer is not told who: a person's retest is still a person's. */}
          {r.performed_by_name || (r.kind === "person" ? "A team member" : "RiftScope")} · {dateTime(when)}
        </span>
      </div>
      {r.kind === "person" && r.note && (
        <p className="text-sm break-words whitespace-pre-line text-fg-muted">{r.note}</p>
      )}
      {r.attachments.length > 0 && (
        <ul className="space-y-0.5">
          {r.attachments.map((a) => (
            <li key={a.id} className="flex items-center gap-1.5 text-xs">
              <Paperclip className="size-3 shrink-0 text-fg-subtle" aria-hidden />
              <a
                href={attachmentPath(a)}
                download={a.filename}
                className="min-w-0 truncate font-mono text-accent-text underline-offset-2 hover:underline"
              >
                {a.filename}
              </a>
              <span className="shrink-0 text-fg-muted">{fileSize(a.size)}</span>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}
