import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { Panel, PanelHeader, Skeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { capitalize, scanName, stamp } from "@/features/home/format";
import { api } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import { scanPath } from "@/lib/nav";
import type { ScanSettingsPayload, SecondApprover } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";
import { planAgainPath, recentDecisions } from "./decisions";
import type { DecidedScan } from "./types";

/** The latest approvals and rejections of scan plans, for everyone who plans
 *  scans: what was decided, by whom, and a rejection's reason. */
export function DecidedRecently({
  scans,
  pending,
  nameOf,
}: {
  scans: readonly DecidedScan[] | undefined;
  pending: boolean;
  /** A target's name, from its id; null when it is not known. */
  nameOf: (targetId: string) => string | null;
}) {
  const { user, can } = useAuth();
  const now = useNow(true, 60_000);
  const lines = recentDecisions(scans ?? [], user?.id);
  return (
    <Panel className="overflow-hidden">
      <PanelHeader title="Decided recently" />
      {pending ? (
        <div role="status" aria-label="Loading" className="space-y-3 p-3.5">
          <Skeleton className="w-48" />
          <Skeleton className="w-40" />
        </div>
      ) : lines.length === 0 ? (
        <p className="px-3.5 py-3 text-sm text-fg-muted">No plan decided yet.</p>
      ) : (
        <ul aria-label="Decided recently" className="divide-y divide-border">
          {lines.map(({ scan: s, verdict, by, at }) => {
            const target = nameOf(s.target_id) ?? s.target_hostname;
            const what = s.pentest_id && s.round ? `Pentest round ${s.round} of ${target}` : `${capitalize(scanName(s))} of ${target}`;
            const note = verdict === "Rejected" ? s.decision_note.trim() : "";
            return (
              <li key={s.id} className="space-y-0.5 px-3.5 py-2.5 text-sm">
                <p className="text-fg [overflow-wrap:anywhere]">
                  <span className="font-medium">{verdict}</span> ·{" "}
                  <Link to={scanPath(s.id)} className="hover:underline">
                    {what}
                  </Link>
                </p>
                <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">
                  {by ? capitalize(by) : "Someone"}
                  {note && `: “${note}”`} ·{" "}
                  <time dateTime={at} title={absoluteTime(at)} className="tabular-nums">
                    {stamp(at, now)}
                  </time>
                </p>
                {verdict === "Rejected" && can("scans:run") && (
                  <Link
                    to={planAgainPath(s.target_id)}
                    className="inline-block text-xs font-medium text-accent-text underline-offset-2 hover:text-fg hover:underline"
                  >
                    Plan again
                  </Link>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}

const POLICY: Record<SecondApprover, string> = {
  off: "One approver per plan, who may be the person who asked.",
  destructive: "State-changing plans need a second person. Other plans: one approver.",
  always: "Every plan needs a second person: whoever asked cannot approve it.",
};

/** Who may approve a plan, in a line (scans:run reads it), and where it is
 *  changed: an Admin changes it in Scan configuration. */
export function ApprovalPolicy() {
  const { can } = useAuth();
  const settings = useQuery({
    queryKey: ["scan-settings"],
    queryFn: () => api.get<ScanSettingsPayload>("/system/scan-settings"),
    enabled: can("scans:run"),
  });
  if (!can("scans:run")) return null;
  const policy = settings.data?.settings.second_approver;
  const link = "text-xs font-medium text-accent-text underline-offset-2 hover:text-fg hover:underline";
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Approval policy"
        info="Who may approve a scan plan or a schedule, for every project. A plan that changes the target still asks its approver once more before it runs."
      />
      <div className="space-y-2 px-3.5 py-3">
        {policy ? (
          <p className="text-sm text-fg">{POLICY[policy] ?? POLICY.off}</p>
        ) : settings.isError ? (
          <p className="text-sm text-fg-muted">Couldn't read the policy.</p>
        ) : (
          <Skeleton className="w-56" />
        )}
        {can("system:manage") ? (
          <Link to="/admin/scan-configuration?tab=approval" className={`block ${link}`}>
            Change in Admin › Scan configuration
          </Link>
        ) : (
          can("projects:manage") && (
            <p className="text-xs text-fg-muted">
              An Admin changes it in{" "}
              <Link to="/admin/scan-configuration?tab=approval" className={link}>
                Admin › Scan configuration
              </Link>
            </p>
          )
        )}
      </div>
    </Panel>
  );
}
