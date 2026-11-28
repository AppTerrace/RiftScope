import { Link, useNavigate, useParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Button,
  ErrorState,
  LoadingState,
  SeverityBadge,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";
import { ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import type { Finding } from "@/lib/types";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { ComplianceCard } from "./ComplianceCard";
import { FalsePositiveMemory } from "./FalsePositiveMemory";
import { FindingActionBar } from "./FindingActionBar";
import { FindingAiStrip } from "./FindingAiStrip";
import { FindingHistory } from "./FindingHistory";
import { FindingMarkers, PriorityBadge } from "./FindingMarkers";
import { FindingPager } from "./FindingPager";
import {
  EvidencePanel,
  FindingState,
  FixInShort,
  NotePanel,
  RatingPanel,
  TracePanel,
  WhereLine,
  WherePanel,
  WhoPanel,
} from "./FindingParts";
import { IssueTrackerCard } from "./IssueTrackerCard";
import { actionLabel, nextStep, showsTriage } from "./lifecycle";
import { AttachmentsPanel, WrittenPanel } from "./PersonPanels";
import { RemediationCard } from "./RemediationCard";
import { RetestsPanel } from "./RetestsPanel";
import { StatusPath } from "./StatusPath";
import { TriagePanel } from "./TriagePanel";
import { useFinding, useFindingActions, useFindingHistory, type FindingActions } from "./useFindingActions";
import { useFindingWalk } from "./useFindingWalk";
import { shownTitle } from "./work";

type Tab = "details" | "fix" | "history";
const TABS: Tab[] = ["details", "fix", "history"];

/** One finding on a page of its own (/findings/:findingId): where it is and
 *  what showed it first, the one next step, the fix, and its history. Opened
 *  from a list, it walks that list: Previous, Next, J and K, and a triage
 *  decision moves on to the next finding. */
export function FindingPage() {
  const { findingId = "" } = useParams();
  const query = useFinding(findingId);

  if (query.isPending) {
    return (
      <PageBody>
        <LoadingState label="Loading finding" />
      </PageBody>
    );
  }
  if (query.isError) {
    const gone = query.error instanceof ApiError && query.error.status === 404;
    return (
      <PageBody>
        <ErrorState
          title={gone ? "Finding not found" : "Couldn't open this finding"}
          message={gone ? undefined : (query.error as Error).message}
          onRetry={gone ? undefined : () => void query.refetch()}
        />
        <div className="mt-4 text-center">
          <Button asChild size="sm">
            <Link to="/findings">Back to Findings</Link>
          </Button>
        </div>
      </PageBody>
    );
  }
  // Keyed: a fix note typed on one finding is not another's.
  return <FindingView key={query.data.id} finding={query.data} />;
}

/** The name of the step this person would take next, for the status line. */
function nextName(a: FindingActions): string | null {
  const f = a.finding;
  if (showsTriage(a)) return f.status === "open" ? "Confirm" : "Assign";
  const step = nextStep(f, a);
  if (!step) return null;
  if (step.kind === "retest") return "Retest this check";
  if (step.kind === "plan") return "Plan a retest";
  if (step.kind === "record") return "Record retest";
  if (step.kind === "assign") return "Assign";
  return actionLabel(f.status, step.to);
}

function FindingView({ finding: f }: { finding: Finding }) {
  const a = useFindingActions(f);
  const navigate = useNavigate();
  const walk = useFindingWalk(f.id);
  // The tab is in the address, so "Fix guidance" can be linked to; the list
  // the finding was opened from is kept beside it.
  const [state, setState] = useQueryState({ tab: "details" });
  const tab = oneOf<Tab>(state.tab, TABS, "details");
  const history = useFindingHistory(f.id);
  const triage = showsTriage(a);
  // Decided: on to the next finding of the list, worked out before the
  // decision moved this one.
  const next = walk?.next ?? null;
  const moveOn = () => {
    if (next) navigate(next, { replace: true });
  };

  return (
    <div>
      <header className="border-b border-border bg-surface px-4 pt-5 sm:px-6">
        <div className="flex flex-col gap-4 pb-4 md:flex-row md:items-start md:justify-between md:gap-6">
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={f.severity} />
              {f.priority && <PriorityBadge priority={f.priority} due />}
              <FindingMarkers finding={f} />
            </div>
            <h1 className="text-xl font-semibold tracking-[-0.015em] [overflow-wrap:anywhere] text-fg">{shownTitle(f)}</h1>
            <WhereLine finding={f} />
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2 md:flex-col md:items-end">
            {walk && <FindingPager walk={walk} />}
            <FindingActionBar a={a} />
          </div>
        </div>
        <div className="space-y-2 pb-4">
          <StatusPath finding={f} next={nextName(a)} />
          <FindingState a={a} />
        </div>
        <FindingAiStrip finding={f} />
      </header>

      <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1fr)_320px] xl:grid-rows-[auto_1fr]">
        {/* First on a phone, beside the evidence on a wide screen. */}
        {triage && <TriagePanel a={a} onDecided={moveOn} className="xl:col-start-2 xl:row-start-1" />}
        <Tabs
          value={tab}
          onValueChange={(v) => setState({ tab: v })}
          className="min-w-0 xl:col-start-1 xl:row-span-2 xl:row-start-1"
        >
          <div className="border-b border-border">
            <TabsList aria-label="Finding sections">
              <TabsTrigger value="details">Details</TabsTrigger>
              <TabsTrigger value="fix">Fix guidance</TabsTrigger>
              <TabsTrigger value="history">
                History
                {!!history.data?.length && (
                  <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                    {history.data.length.toLocaleString()}
                  </span>
                )}
              </TabsTrigger>
            </TabsList>
          </div>
          {/* Only the open tab is mounted, so only it asks the API for anything. */}
          <TabsContent value="details" className="mt-4 space-y-4">
            <NotePanel finding={f} />
            <EvidencePanel finding={f} />
            <WrittenPanel finding={f} />
            <AttachmentsPanel finding={f} />
            <FixInShort finding={f} onOpenFix={() => setState({ tab: "fix" })} />
            <WherePanel finding={f} />
          </TabsContent>
          <TabsContent value="fix" className="mt-4 space-y-4">
            <RemediationCard finding={f} />
            <IssueTrackerCard finding={f} />
            <FalsePositiveMemory finding={f} />
          </TabsContent>
          <TabsContent value="history" className="mt-4 space-y-4">
            <RetestsPanel finding={f} />
            <FindingHistory finding={f} />
          </TabsContent>
        </Tabs>

        {/* Beside the tabs on a wide screen; under them, two by two, on a tablet. */}
        <aside
          aria-label="Trace, owner and rating"
          className={cn(
            "grid grid-cols-[minmax(0,1fr)] items-start gap-4 md:grid-cols-2 xl:col-start-2 xl:grid-cols-[minmax(0,1fr)]",
            triage ? "xl:row-start-2" : "xl:row-span-2 xl:row-start-1",
          )}
        >
          <TracePanel finding={f} />
          <WhoPanel a={a} />
          <RatingPanel a={a} />
          <ComplianceCard finding={f} />
        </aside>
      </PageBody>
    </div>
  );
}
