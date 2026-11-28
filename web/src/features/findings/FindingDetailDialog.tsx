import { ArrowUpRight } from "lucide-react";
import { Link } from "react-router-dom";

import { Dialog, DialogContent, ErrorState, LoadingState, SeverityBadge } from "@/components/ui";
import type { ApiError } from "@/lib/api";
import type { Finding } from "@/lib/types";
import { ComplianceCard } from "./ComplianceCard";
import { FalsePositiveMemory } from "./FalsePositiveMemory";
import { FindingActionBar } from "./FindingActionBar";
import { FindingMarkers, PriorityBadge } from "./FindingMarkers";
import { FindingAiStrip } from "./FindingAiStrip";
import {
  EvidencePanel,
  FindingState,
  NotePanel,
  RatingPanel,
  TracePanel,
  WhereLine,
  WherePanel,
  WhoPanel,
} from "./FindingParts";
import { IssueTrackerCard } from "./IssueTrackerCard";
import { findingPath, showsTriage } from "./lifecycle";
import { AttachmentsPanel, WrittenPanel } from "./PersonPanels";
import { RemediationCard } from "./RemediationCard";
import { StatusPath } from "./StatusPath";
import { TriagePanel } from "./TriagePanel";
import { useFinding, useFindingActions } from "./useFindingActions";
import { shownTitle } from "./work";

/** A finding over the page it was opened from (a scan's findings): the same
 *  parts and actions as its own page, one under the other, with the way to
 *  that page. */
export function FindingDetailDialog({
  findingId,
  open,
  onOpenChange,
}: {
  findingId: string | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const query = useFinding(findingId, { enabled: open });
  const f = query.data;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        style={{ maxWidth: "46rem" }}
        title={f ? shownTitle(f) : "Finding"}
        description={
          f ? (
            <span className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={f.severity} />
              {f.priority && <PriorityBadge priority={f.priority} due />}
              <FindingMarkers finding={f} />
            </span>
          ) : undefined
        }
      >
        {query.isError ? (
          <ErrorState
            title="Couldn't open this finding"
            message={(query.error as ApiError).message}
            onRetry={() => void query.refetch()}
          />
        ) : query.isPending || !f ? (
          <LoadingState label="Loading finding" />
        ) : (
          <FindingDetail key={f.id} finding={f} />
        )}
      </DialogContent>
    </Dialog>
  );
}

function FindingDetail({ finding: f }: { finding: Finding }) {
  const a = useFindingActions(f);
  return (
    <div className="space-y-4">
      <WhereLine finding={f} />
      <div className="space-y-2">
        <StatusPath finding={f} />
        <FindingState a={a} />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          to={findingPath(f.id)}
          className="inline-flex items-center gap-1 text-sm font-medium text-accent-text underline-offset-2 hover:underline"
        >
          Open the finding's page <ArrowUpRight className="size-3.5" aria-hidden />
        </Link>
        <FindingActionBar a={a} />
      </div>
      <FindingAiStrip finding={f} />
      {showsTriage(a) && <TriagePanel a={a} />}
      <NotePanel finding={f} />
      <EvidencePanel finding={f} />
      <WrittenPanel finding={f} />
      <AttachmentsPanel finding={f} />
      <WherePanel finding={f} />
      <TracePanel finding={f} />
      <WhoPanel a={a} />
      <RatingPanel a={a} />
      <RemediationCard finding={f} />
      <IssueTrackerCard finding={f} />
      <FalsePositiveMemory finding={f} />
      <ComplianceCard finding={f} />
    </div>
  );
}
