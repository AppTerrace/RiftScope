import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Button, Skeleton } from "@/components/ui";
import { useScans } from "@/features/approvals/queries";
import { useAuth } from "@/features/auth/useAuth";
import { ManualFindingDialog } from "@/features/findings/ManualFindingDialog";
import { api } from "@/lib/api";
import type { FindingSummary, Project } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { AssessmentWindows } from "./AssessmentWindows";
import { LatestReports, RiskSummary } from "./ClientPanels";
import { firstName, fmt, greeting, plural } from "./format";
import { NeedsYou } from "./NeedsYou";
import { RecentActivity } from "./RecentActivity";
import { SetupChecklist } from "./SetupChecklist";
import { MINE_SHOWN, useNeedsYou } from "./useNeedsYou";
import { nearestClosing } from "./windows";
import { YourTargets } from "./YourTargets";

/** Home: built for the person signed in. Staff see what needs them, their
 *  targets, the windows of their projects and what happened lately; a client
 *  viewer sees where their projects stand and the latest reports. Nothing is
 *  shown that the role could only be told it may not see. */
export function HomePage() {
  const { user, can } = useAuth();
  const now = useNow(true, 60_000);
  const client = user?.role === "ClientViewer";
  const canTargets = can("targets:read");
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: can("projects:read"),
  });
  const scans = useScans(!client && canTargets);
  const needs = useNeedsYou();
  const open = useQuery({
    queryKey: ["findings", "summary", { unresolved: true }],
    queryFn: () => api.get<FindingSummary>("/findings/summary?unresolved=true"),
    enabled: client && can("findings:read"),
  });

  if (!user) return null;

  const closing = projects.data ? nearestClosing(projects.data, now) : null;
  const count = needs.items.filter((i) => !i.waiting).length;
  // null while it is being worked out: a placeholder stands in for it.
  let line: string | null;
  if (client) {
    line = open.data
      ? open.data.total === 0
        ? "No finding is open."
        : `${plural(open.data.total, "finding")} open.`
      : !can("findings:read") || open.isError
        ? ""
        : null;
  } else {
    line = needs.isLoading
      ? null
      : count === 0
        ? "Nothing needs you right now."
        : `${plural(count, "thing")} need${count === 1 ? "s" : ""} you.`;
  }
  const orgs = new Set((projects.data ?? []).map((p) => p.organization_id));

  return (
    <div>
      <PageHeader
        title={`${greeting(new Date(now).getHours())}, ${firstName(user)}`}
        description={
          line === null ? (
            <Skeleton className="mt-1 h-4 w-64" />
          ) : (
            [line, closing].filter(Boolean).join(" ")
          )
        }
        actions={
          !client && (can("findings:write") || can("scans:run")) ? (
            <>
              <ManualFindingDialog />
              {can("scans:run") && (
                <Button asChild size="sm" variant="primary">
                  <Link to="/scans">
                    <Plus /> New scan
                  </Link>
                </Button>
              )}
            </>
          ) : undefined
        }
      />
      <PageBody className="space-y-5">
        {client ? (
          can("findings:read") && <RiskSummary />
        ) : (
          <NeedsYou
            items={needs.items}
            isLoading={needs.isLoading}
            footer={
              user.role === "Developer" && needs.mineTotal > MINE_SHOWN ? (
                <Link
                  to="/findings?view=mine"
                  className="block border-t border-border px-3.5 py-2 text-xs font-medium text-fg-muted hover:text-fg hover:underline"
                >
                  All {fmt(needs.mineTotal)} findings assigned to you
                </Link>
              ) : undefined
            }
          />
        )}

        <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
          <div className="space-y-5">
            {canTargets && !client && <YourTargets projects={projects.data} scans={scans.data} />}
            {client && can("reports:read") && <LatestReports />}
          </div>
          <div className="space-y-5">
            {user.role === "Admin" && <SetupChecklist projects={projects.data} scans={scans.data} />}
            {can("projects:read") && (
              <AssessmentWindows projects={projects.data} canManage={can("projects:manage")} showOrg={orgs.size > 1} />
            )}
            {!client && (can("audit:read") || canTargets) && (
              <RecentActivity
                projects={projects.data}
                scans={scans.data}
                scansPending={canTargets && scans.isPending}
              />
            )}
          </div>
        </div>
      </PageBody>
    </div>
  );
}
