import { Link, useParams } from "react-router-dom";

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
import { useAuth } from "@/features/auth/useAuth";
import { ApiError } from "@/lib/api";
import type { Finding } from "@/lib/types";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { ComplianceCard } from "./ComplianceCard";
import { FalsePositiveMemory } from "./FalsePositiveMemory";
import { FindingActionBar } from "./FindingActionBar";
import { FindingHistory } from "./FindingHistory";
import { FindingMarkers, PriorityBadge } from "./FindingMarkers";
import {
  EvidencePanel,
  FindingState,
  FixInShort,
  RatingPanel,
  TracePanel,
  WhereLine,
  WherePanel,
  WhoPanel,
} from "./FindingParts";
import { IssueTrackerCard } from "./IssueTrackerCard";
import { RemediationCard } from "./RemediationCard";
import { StatusPath } from "./StatusPath";
import { useFinding, useFindingActions, useFindingHistory } from "./useFindingActions";

type Tab = "details" | "fix" | "history";
const TABS: Tab[] = ["details", "fix", "history"];

/** One finding on a page of its own (/findings/:findingId): where it is and
 *  what showed it first, the one next step, the fix, and its history. */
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

function FindingView({ finding: f }: { finding: Finding }) {
  const a = useFindingActions(f);
  const { can } = useAuth();
  // The tab is in the address, so "Fix guidance" can be linked to.
  const [state, setState] = useQueryState({ tab: "details" });
  const tab = oneOf<Tab>(state.tab, TABS, "details");
  const history = useFindingHistory(f.id, can("audit:read"));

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
            <h1 className="text-xl font-semibold tracking-[-0.015em] [overflow-wrap:anywhere] text-fg">{f.title}</h1>
            <WhereLine finding={f} />
          </div>
          <div className="shrink-0">
            <FindingActionBar a={a} />
          </div>
        </div>
        <div className="space-y-2 pb-4">
          <StatusPath finding={f} />
          <FindingState a={a} />
        </div>
      </header>

      <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        <Tabs value={tab} onValueChange={(v) => setState({ tab: v })} className="min-w-0">
          <div className="border-b border-border">
            <TabsList aria-label="Finding sections">
              <TabsTrigger value="details">Details</TabsTrigger>
              <TabsTrigger value="fix">Fix guidance</TabsTrigger>
              <TabsTrigger value="history">
                History
                {!!history.data?.total && (
                  <span className="font-mono text-2xs text-fg-subtle tabular-nums">
                    {history.data.total.toLocaleString()}
                  </span>
                )}
              </TabsTrigger>
            </TabsList>
          </div>
          {/* Only the open tab is mounted, so only it asks the API for anything. */}
          <TabsContent value="details" className="mt-4 space-y-4">
            <EvidencePanel finding={f} />
            <FixInShort finding={f} onOpenFix={() => setState({ tab: "fix" })} />
            <WherePanel finding={f} />
          </TabsContent>
          <TabsContent value="fix" className="mt-4 space-y-4">
            <RemediationCard finding={f} />
            <IssueTrackerCard finding={f} />
            <FalsePositiveMemory finding={f} />
          </TabsContent>
          <TabsContent value="history" className="mt-4">
            <FindingHistory finding={f} />
          </TabsContent>
        </Tabs>

        {/* Beside the tabs on a wide screen; under them, two by two, on a tablet. */}
        <aside
          aria-label="Trace, owner and rating"
          className="grid grid-cols-[minmax(0,1fr)] items-start gap-4 md:grid-cols-2 xl:grid-cols-[minmax(0,1fr)]"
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
