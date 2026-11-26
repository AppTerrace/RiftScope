import { CircleCheck, Inbox } from "lucide-react";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { EmptyState, ErrorState, Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { plural, targetName } from "@/features/home/format";
import { ScanDetailDialog } from "@/features/scans/ScanDetailDialog";
import { targetPath } from "@/lib/nav";
import type { ScanRow } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { ProposalCard, RoundProposalCard, ScanPlanCard } from "./ApprovalCard";
import { APPROVAL_KINDS, approvalItems, countByKind, FINDING_AGENTS, KIND_TAB, type ApprovalItem, type ApprovalKind } from "./items";
import { usePendingProposals, useScans, useTargets, useUsers } from "./queries";
import { ApprovalPolicy, DecidedRecently } from "./Rail";

type Tab = ApprovalKind | "all";

/** Every decision waiting for a person, in one inbox: scan plans, pentest
 *  rounds and AI proposals — for whoever may take it. Each card says what it
 *  sends, whether it changes the target and its limits; Approve when that is
 *  enough, Review for the whole plan. */
export function ApprovalsPage() {
  const { can, user } = useAuth();
  const canPlans = can("scans:run");
  const canAi = can("ai:approve") && can("ai:propose");
  const scans = useScans(canPlans);
  const proposals = usePendingProposals(canAi);
  const targets = useTargets(can("targets:read"));
  const users = useUsers(can("users:read"));
  const [params, setParams] = useQueryState({ kind: "all" });
  const [reviewing, setReviewing] = useState<ScanRow | null>(null);

  // The kinds this person decides: plans with scans:run, proposals with ai:approve.
  const kinds = APPROVAL_KINDS.filter((k) => (k === "scan" ? canPlans : k === "ai" ? canAi : canPlans || canAi));
  const tab = oneOf<Tab>(params.kind, ["all", ...kinds], "all");
  const items = approvalItems(scans.data, proposals.data, can);
  const counts = countByKind(items);
  const loading = (canPlans && scans.isPending) || (canAi && proposals.isPending);
  const failed = [scans, proposals].find((q) => q.isError);

  const targetById = new Map((targets.data ?? []).map((t) => [t.id, t]));
  const people = new Map((users.data ?? []).map((u) => [u.id, u.name || u.email]));
  // A pentest's rounds are scans of its target: they say which target it is.
  const pentestTarget = new Map((scans.data ?? []).flatMap((s) => (s.pentest_id ? [[s.pentest_id, s.target_id] as const] : [])));
  const scanTarget = new Map((scans.data ?? []).map((s) => [s.id, s.target_id]));

  const nameOf = (targetId: string | undefined, fallback: string | null = null) => {
    const t = targetId ? targetById.get(targetId) : undefined;
    return t ? targetName(t) : fallback;
  };
  const pageOf = (targetId: string | undefined) => {
    const t = targetId ? targetById.get(targetId) : undefined;
    return t ? targetPath(t.project_id, t.id) : null;
  };

  function askedBy(s: ScanRow): string | null {
    if (s.plan.schedule) return `the schedule “${s.plan.schedule.name}”`;
    if (s.requested_by === user?.id) return "you";
    return s.requested_by_name || people.get(s.requested_by) || null;
  }

  /** What a proposal is about and where to read it. */
  function subjectOf(p: AiProposal): { name: string | null; to: string; review: string } {
    if (FINDING_AGENTS.has(p.agent)) return { name: null, to: `/findings/${p.subject_id}`, review: "Open the finding" };
    const targetId =
      p.agent === "planner" ? p.subject_id : p.agent === "input_tests" ? scanTarget.get(p.subject_id) : undefined;
    const page = pageOf(targetId);
    if (page) return { name: nameOf(targetId), to: page, review: "Open the target" };
    return { name: null, to: "/system/ai", review: "Read the proposal" };
  }

  function card(i: ApprovalItem) {
    if (i.scan) {
      return (
        <ScanPlanCard
          key={i.key}
          scan={i.scan}
          target={nameOf(i.scan.target_id, i.scan.target_hostname)!}
          askedBy={askedBy(i.scan)}
          onReview={() => setReviewing(i.scan)}
        />
      );
    }
    const p = i.proposal;
    if (p.agent === "round_designer") {
      const targetId = pentestTarget.get(p.subject_id);
      return (
        <RoundProposalCard key={i.key} proposal={p} target={nameOf(targetId)} reviewTo={pageOf(targetId) ?? "/system/ai"} />
      );
    }
    return <ProposalCard key={i.key} proposal={p} subject={subjectOf(p)} />;
  }

  const decides = canPlans || canAi;
  const waiting = counts.all;

  return (
    <Tabs value={tab} onValueChange={(v) => setParams({ kind: v })}>
      <PageHeader
        title="Approvals"
        description={
          !decides
            ? undefined
            : loading
              ? "Reading what waits…"
              : waiting === 0
                ? "Nothing waits for your decision."
                : `${plural(waiting, "decision")} waiting. Nothing runs until a person approves it.`
        }
        info="Scan plans, pentest rounds and AI proposals wait here for a person who may decide them. Each card says what it sends, whether it changes the target, and its limits. Review opens the whole plan; Reject sends nothing and keeps it on record."
      >
        {decides && (
          <TabsList aria-label="Kinds of approval">
            <TabsTrigger value="all" count={loading ? undefined : counts.all}>
              All
            </TabsTrigger>
            {kinds.map((k) => (
              <TabsTrigger key={k} value={k} count={loading ? undefined : counts[k]}>
                {KIND_TAB[k]}
              </TabsTrigger>
            ))}
          </TabsList>
        )}
      </PageHeader>

      <PageBody>
        {!decides ? (
          <EmptyState
            icon={Inbox}
            title="Nothing for you to decide"
            description="Scan plans are approved by testers, leads and admins; AI proposals by leads and admins."
          />
        ) : (
          <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
            <div>
              {(["all", ...kinds] as Tab[]).map((t) => {
                const shown = t === "all" ? items : items.filter((i) => i.kind === t);
                return (
                  <TabsContent key={t} value={t} className="space-y-3.5">
                    {loading ? (
                      <div role="status" aria-label="Loading" className="space-y-3.5">
                        {[0, 1].map((n) => (
                          <Skeleton key={n} className="h-[148px] rounded-[var(--radius-lg)]" />
                        ))}
                      </div>
                    ) : failed ? (
                      <ErrorState message={(failed.error as Error).message} onRetry={() => void failed.refetch()} />
                    ) : shown.length === 0 ? (
                      <div className="rounded-[var(--radius-lg)] border border-border bg-surface">
                        <EmptyState
                          icon={CircleCheck}
                          title={t === "all" ? "Nothing waits for your decision" : `No ${KIND_TAB[t].toLowerCase()} wait`}
                          className="py-10"
                        />
                      </div>
                    ) : (
                      shown.map(card)
                    )}
                  </TabsContent>
                );
              })}
            </div>
            <aside aria-label="Decisions and policy" className="space-y-4">
              {can("audit:read") && <DecidedRecently scans={scans.data} targets={targets.data} users={users.data} />}
              <ApprovalPolicy />
            </aside>
          </div>
        )}
      </PageBody>
      <ScanDetailDialog scan={reviewing} open={!!reviewing} onOpenChange={(o) => !o && setReviewing(null)} />
    </Tabs>
  );
}
