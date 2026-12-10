import { CircleCheck, Crosshair, Inbox } from "lucide-react";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { EmptyState, ErrorState, Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { plural, targetName } from "@/features/home/format";
import { ScanDetailDialog } from "@/features/scans/ScanDetailDialog";
import { targetPath } from "@/lib/nav";
import type { ScanRow } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import {
  LetterCard,
  ProposalCard,
  RoundProposalCard,
  ScanPlanCard,
  ScheduleCard,
  type ProposalSubject,
} from "./ApprovalCard";
import { decidedKinds, FINDING_AGENTS, KIND_TAB, type ApprovalItem, type ApprovalKind } from "./items";
import { useProjects, useScans, useTargets, useUsers } from "./queries";
import { ApprovalPolicy, DecidedRecently } from "./Rail";
import { useApprovalItems } from "./usePendingApprovals";
import { hostPort, projectChips, type ChipSpec, type ProjectRef } from "./where";

type Tab = ApprovalKind | "all";

/** Every decision waiting for a person, in one inbox: scan plans, pentest
 *  rounds, authorization letters, schedules and AI proposals — for whoever
 *  may take it, on the tab `?kind=` names. Each card names its target,
 *  project, client and window, and says what it sends, whether it changes
 *  the target and its limits; Review opens the whole plan. */
export function ApprovalsPage() {
  const { can, user } = useAuth();
  const kinds = decidedKinds(can);
  const decides = kinds.length > 0;
  const { items, counts, isLoading: loading, failed } = useApprovalItems({ every: 30_000, follow: true });
  // The same list the inbox reads (cached under one key): for names and for decisions.
  const scans = useScans(can("scans:run"));
  const targets = useTargets(can("targets:read"));
  const projects = useProjects(can("projects:read"));
  const users = useUsers(can("users:read"));
  const [params, setParams] = useQueryState({ kind: "all" });
  const [reviewing, setReviewing] = useState<ScanRow | null>(null);
  const now = useNow(true, 60_000);

  const tab = oneOf<Tab>(params.kind, ["all", ...kinds], "all");
  const targetById = new Map((targets.data ?? []).map((t) => [t.id, t]));
  const projectById = new Map<string, ProjectRef>((projects.data ?? []).map((p) => [p.id, p]));
  const people = new Map((users.data ?? []).map((u) => [u.id, u.name || u.email]));
  // A pentest's rounds are scans of its target: they say which target it is.
  const pentestTarget = new Map((scans.data ?? []).flatMap((s) => (s.pentest_id ? [[s.pentest_id, s.target_id] as const] : [])));
  const scanTarget = new Map((scans.data ?? []).map((s) => [s.id, s.target_id]));
  const waitingOthers = items.filter((i) => i.waiting).length;

  const nameOf = (targetId: string | undefined) => {
    const t = targetId ? targetById.get(targetId) : undefined;
    return t ? targetName(t) : null;
  };
  const projectOf = (projectId: string | null | undefined, targetId?: string) =>
    projectById.get(projectId ?? targetById.get(targetId ?? "")?.project_id ?? "");

  function askedBy(s: ScanRow): string | null {
    if (s.plan.schedule) return `the schedule “${s.plan.schedule.name}”`;
    if (s.requested_by === user?.id) return "you";
    return s.requested_by_name || people.get(s.requested_by) || null;
  }

  /** A target as a proposal's chip names it. */
  const targetChipOf = (id: string): ChipSpec | undefined => {
    const t = targetById.get(id);
    return t ? { icon: Crosshair, label: targetName(t), to: targetPath(t.project_id, t.id), title: "Target" } : undefined;
  };

  /** What a proposal is about, where to read it, and where it belongs. */
  function subjectOf(p: AiProposal): ProposalSubject {
    if (FINDING_AGENTS.has(p.agent)) {
      return {
        name: null,
        to: `/findings/${p.subject_id}`,
        review: "Open the finding",
        chips: projectChips(projectOf(p.project_id), now),
        targetChipOf,
      };
    }
    const targetId =
      p.agent === "planner" ? p.subject_id : p.agent === "input_tests" ? scanTarget.get(p.subject_id) : undefined;
    const t = targetId ? targetById.get(targetId) : undefined;
    if (t) {
      return {
        name: targetName(t),
        to: targetPath(t.project_id, t.id),
        review: "Open the target",
        chips: projectChips(projectOf(t.project_id), now),
      };
    }
    const project = projectOf(p.project_id);
    if (p.agent === "reporter" && project) {
      // Named by its project: the client is the chip, and no window applies.
      return {
        name: project.name,
        to: `/projects/${project.id}`,
        review: "Open the project",
        chips: projectChips({ ...project, window_end: "" }, now).slice(1),
      };
    }
    return { name: null, to: "/admin/ai", review: "Read it in AI agents", chips: projectChips(project, now) };
  }

  function card(i: ApprovalItem) {
    if ("scan" in i) {
      const t = targetById.get(i.scan.target_id);
      return (
        <ScanPlanCard
          key={i.key}
          scan={i.scan}
          target={t}
          project={projectOf(i.scan.project_id, i.scan.target_id)}
          askedBy={askedBy(i.scan)}
          onReview={() => setReviewing(i.scan)}
          waiting={i.waiting}
        />
      );
    }
    if ("letter" in i) return <LetterCard key={i.key} letter={i.letter} waiting={i.waiting} />;
    if ("schedule" in i) {
      const s = i.schedule;
      return (
        <ScheduleCard
          key={i.key}
          schedule={s}
          type={targetById.get(s.target_id)?.type}
          project={projectOf(s.project_id, s.target_id)}
          asker={s.changed_by === user?.id ? "you" : s.changed_by_name || people.get(s.changed_by) || "someone"}
          waiting={i.waiting}
        />
      );
    }
    const p = i.proposal;
    if (p.agent === "round_designer") {
      const targetId = pentestTarget.get(p.subject_id);
      return (
        <RoundProposalCard
          key={i.key}
          proposal={p}
          target={targetId ? targetById.get(targetId) : undefined}
          project={projectOf(p.project_id, targetId)}
        />
      );
    }
    return <ProposalCard key={i.key} proposal={p} subject={subjectOf(p)} />;
  }

  const waiting = counts.all;
  const reviewTarget = reviewing ? targetById.get(reviewing.target_id) : undefined;

  return (
    <Tabs value={tab} onValueChange={(v) => setParams({ kind: v })}>
      <PageHeader
        title="Approvals"
        description={
          !decides
            ? undefined
            : loading
              ? "Reading what waits…"
              : failed && waiting === 0
                ? "Couldn't read what waits"
                : [
                  waiting === 0 ? "Nothing waits for your decision" : `${plural(waiting, "decision")} waiting`,
                  waitingOthers > 0 ? `${plural(waitingOthers, "more", "more")} for someone else` : null,
                ]
                  .filter(Boolean)
                  .join(" · ")
        }
        info="Scan plans, pentest rounds, authorization letters, schedules and AI proposals wait here for a person who may decide them. Nothing runs until a person approves it. Each card says what it sends, whether it changes the target, and its limits; a plan that changes the target asks once more before it runs. Review opens the whole plan. Reject sends nothing and keeps it on record."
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
            description="Scan plans and schedules are approved by testers, leads and admins; letters and AI proposals by leads and admins."
          />
        ) : (
          <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
            <div>
              {(["all", ...kinds] as Tab[]).map((t) => {
                const shown = t === "all" ? items : items.filter((i) => i.kind === t);
                const mine = shown.filter((i) => !i.waiting);
                const others = shown.filter((i) => i.waiting);
                return (
                  <TabsContent key={t} value={t} className="space-y-3.5">
                    {loading ? (
                      <div role="status" aria-label="Loading" className="space-y-3.5">
                        {[0, 1].map((n) => (
                          <Skeleton key={n} className="h-[148px] rounded-[var(--radius-lg)]" />
                        ))}
                      </div>
                    ) : failed ? (
                      <ErrorState
                        message={(failed.error as Error).message}
                        onRetry={() => void failed.refetch()}
                      />
                    ) : (
                      <>
                        {mine.length === 0 ? (
                          <div className="rounded-[var(--radius-lg)] border border-border bg-surface">
                            <EmptyState
                              icon={CircleCheck}
                              title={t === "all" ? "Nothing waits for your decision" : `No ${KIND_TAB[t].toLowerCase()} wait for you`}
                              className="py-10"
                            />
                          </div>
                        ) : (
                          mine.map(card)
                        )}
                        {others.length > 0 && (
                          <section aria-label="Waiting for someone else" className="space-y-3.5 pt-2">
                            <h2 className="label-mono">Waiting for someone else</h2>
                            {others.map(card)}
                          </section>
                        )}
                      </>
                    )}
                  </TabsContent>
                );
              })}
            </div>
            <aside aria-label="Policy and decisions" className="space-y-4">
              <ApprovalPolicy />
              {can("scans:run") && (
                <DecidedRecently scans={scans.data} pending={scans.isPending} nameOf={(id) => nameOf(id)} />
              )}
            </aside>
          </div>
        )}
      </PageBody>
      <ScanDetailDialog
        scan={reviewing}
        open={!!reviewing}
        onOpenChange={(o) => !o && setReviewing(null)}
        target={
          reviewTarget
            ? { name: `${targetName(reviewTarget)} · ${hostPort(reviewTarget)}`, href: targetPath(reviewTarget.project_id, reviewTarget.id) }
            : undefined
        }
      />
    </Tabs>
  );
}
