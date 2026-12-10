import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Button, Skeleton } from "@/components/ui";
import { useProjects, useSchedules, useScans, useTargets } from "@/features/approvals/queries";
import type { RetestedFinding } from "@/features/approvals/types";
import { useAuth } from "@/features/auth/useAuth";
import { ManualFindingDialog } from "@/features/findings/ManualFindingDialog";
import { SamplePanel } from "@/features/sample/SamplePanel";
import { api } from "@/lib/api";
import { useNow } from "@/lib/useNow";
import { AssessmentWindows } from "./AssessmentWindows";
import { ClientHome } from "./ClientHome";
import { RecentlyRetested, YourFindingsByTarget } from "./DeveloperPanels";
import { firstName, fmt, greeting, plural } from "./format";
import { NeedsYou } from "./NeedsYou";
import { RecentActivity } from "./RecentActivity";
import { useMineFindings, useNeedsYou, type MineCounts } from "./useNeedsYou";
import { nearestClosing } from "./windows";
import { YourTargets } from "./YourTargets";

/** Home: built for the person signed in. Staff see what needs them first; a
 *  developer, then their findings by target and the fixes retested lately;
 *  the others, their targets, the windows of their projects and what
 *  happened lately. A client viewer sees where their projects stand. Nothing
 *  is shown that the role could only be told it may not see. */
export function HomePage() {
  const { user } = useAuth();
  if (!user) return null;
  return user.role === "ClientViewer" ? <ClientHome /> : <StaffHome />;
}

/** "1 fix failed its retest. 5 findings are assigned to you." */
function developerLine(m: MineCounts): string {
  const failed =
    m.failed === 0 ? null : m.failed === 1 ? "1 fix failed its retest." : `${fmt(m.failed)} fixes failed their retest.`;
  const assigned =
    m.assigned === 0
      ? "No finding is assigned to you."
      : `${plural(m.assigned, "finding")} ${m.assigned === 1 ? "is" : "are"} assigned to you.`;
  return [failed, assigned].filter(Boolean).join(" ");
}

function StaffHome() {
  const { user, can } = useAuth();
  const now = useNow(true, 60_000);
  const developer = user?.role === "Developer";
  const canTargets = can("targets:read");
  const projects = useProjects(can("projects:read"));
  const scans = useScans(canTargets);
  const needs = useNeedsYou();
  // A developer's own findings, and the fixes of theirs that were closed lately.
  const mine = useMineFindings(developer && needs.mine.assigned > 0);
  const closed = useQuery({
    queryKey: ["findings", "list", { status: "closed", latest: 100 }],
    queryFn: () => api.get<RetestedFinding[]>("/findings?status=closed&sort=last_seen&dir=desc&limit=100"),
    enabled: developer,
  });
  const targets = useTargets(developer && canTargets);
  const schedules = useSchedules(developer && canTargets);

  if (!user) return null;

  const count = needs.items.filter((i) => !i.waiting).length;
  const closing = projects.data ? nearestClosing(projects.data, now) : null;
  // null while it is being worked out: a placeholder stands in for it.
  const line = needs.isLoading
    ? null
    : needs.failed
      ? "Couldn't check what needs you: part of it could not be read."
      : developer
      ? developerLine(needs.mine)
      : [count === 0 ? "Nothing needs you right now." : `${plural(count, "thing")} need${count === 1 ? "s" : ""} you.`, closing]
          .filter(Boolean)
          .join(" ");
  const orgs = new Set((projects.data ?? []).map((p) => p.organization_id));
  const retested = [
    ...(mine.data ?? []),
    ...(closed.data ?? []).filter((f) => f.assignee_id === user.id),
  ];

  return (
    <div>
      <PageHeader
        title={`${greeting(new Date(now).getHours())}, ${firstName(user)}`}
        description={line === null ? <Skeleton className="mt-1 h-4 w-64" /> : line}
        actions={
          developer ? (
            <Button asChild size="sm">
              <Link to="/findings?view=mine">All my findings</Link>
            </Button>
          ) : can("findings:write") || can("scans:run") ? (
            <>
              <ManualFindingDialog />
              {can("scans:run") && (
                <Button asChild size="sm" variant="primary">
                  <Link to="/scans?new=1">
                    <Plus /> New scan
                  </Link>
                </Button>
              )}
            </>
          ) : undefined
        }
      />
      <PageBody className="space-y-5">
        <NeedsYou items={needs.items} isLoading={needs.isLoading} failed={needs.failed} />
        {/* An install with a practice target: a first scan before the paperwork. */}
        {!developer && can("projects:read") && (
          <SamplePanel hasProjects={projects.data ? projects.data.length > 0 : undefined} />
        )}

        {developer ? (
          <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
            <YourFindingsByTarget
              rows={needs.mine.assigned > 0 ? mine.data : []}
              pending={needs.isLoading || (needs.mine.assigned > 0 && mine.isPending)}
              error={mine.error}
              onRetry={() => void mine.refetch()}
              targets={targets.data}
              schedules={schedules.data}
              scans={scans.data}
            />
            <RecentlyRetested rows={retested} pending={closed.isPending} />
          </div>
        ) : (
          <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
            <div className="space-y-5">{canTargets && <YourTargets projects={projects.data} scans={scans.data} />}</div>
            <div className="space-y-5">
              {can("projects:read") && (
                <AssessmentWindows projects={projects.data} canManage={can("projects:manage")} showOrg={orgs.size > 1} />
              )}
              {(can("audit:read") || canTargets) && (
                <RecentActivity projects={projects.data} scans={scans.data} scansPending={canTargets && scans.isPending} />
              )}
            </div>
          </div>
        )}
      </PageBody>
    </div>
  );
}
