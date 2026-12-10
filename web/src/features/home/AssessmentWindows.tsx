import { CalendarRange } from "lucide-react";
import { Link } from "react-router-dom";

import { EmptyState, Panel, PanelHeader, Skeleton } from "@/components/ui";
import { cn } from "@/lib/cn";
import { dayTimeIn } from "@/lib/format";
import type { Project } from "@/lib/types";
import { SampleBadge } from "@/features/sample/SampleBadge";
import { useNow } from "@/lib/useNow";
import { windowRows } from "./windows";

/** The projects under way and their authorization windows: what is open and
 *  until when, what opens next, and what a draft still lacks. */
export function AssessmentWindows({
  projects,
  canManage,
  showOrg,
}: {
  projects: Project[] | undefined;
  /** May finish a draft's setup (projects:manage). */
  canManage: boolean;
  /** Name each project's organization (when there is more than one). */
  showOrg: boolean;
}) {
  const now = useNow(true, 60_000);
  const rows = projects ? windowRows(projects, now) : undefined;
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Assessment windows"
        info="Nothing is scanned outside a project's authorization window. A draft becomes active once its signed Rules of Engagement and who signed them are on file."
      />
      {!rows ? (
        <div role="status" aria-label="Loading" className="space-y-2 p-3.5">
          <Skeleton className="w-40" />
          <Skeleton className="w-56" />
        </div>
      ) : rows.length === 0 ? (
        <EmptyState icon={CalendarRange} title="No project under way" className="py-8" />
      ) : (
        <ul className="divide-y divide-border">
          {rows.map(({ project: p, line, warn, missing }) => (
            <li key={p.id} className="space-y-0.5 px-3.5 py-3">
              <Link to={`/projects/${p.id}`} className="font-medium text-fg hover:underline [overflow-wrap:anywhere]">
                {p.name}
              </Link>
              {p.is_sample && <SampleBadge className="ml-1.5 align-middle" />}
              {showOrg && <span className="ml-1.5 text-xs text-fg-subtle">{p.organization_name}</span>}
              <p
                className={cn("text-sm", warn ? "text-danger" : "text-fg-muted")}
                title={p.status === "active" ? `${dayTimeIn(p.window_start, p.timezone)} – ${dayTimeIn(p.window_end, p.timezone)}` : undefined}
              >
                {line}
                {missing && ` · ${missing}`}
              </p>
              {missing && canManage && (
                <Link to={`/projects/${p.id}`} className="text-xs font-medium text-accent-text hover:underline">
                  Finish setup
                </Link>
              )}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
