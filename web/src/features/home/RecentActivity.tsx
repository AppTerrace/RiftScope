import { useQuery } from "@tanstack/react-query";
import { History } from "lucide-react";
import { Link } from "react-router-dom";

import { EmptyState, Panel, PanelHeader, Skeleton } from "@/components/ui";
import { useTargets, useUsers } from "@/features/approvals/queries";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import type { AuditPage, Project, ScanRow } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { describeAudit, describeScan } from "./activity";
import { shortDate, targetName } from "./format";

/** Lines shown. */
const SHOWN = 6;
/** Audit entries read to find them: sign-ins and settings are skipped. */
const READ = 100;

const stamp = (iso: string, now: number) =>
  `${shortDate(iso, now)}, ${new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" })}`;

/** What happened lately to the work: from the audit log for whoever may read
 *  it, otherwise the latest scans. */
export function RecentActivity({
  projects,
  scans,
  scansPending,
}: {
  projects: Project[] | undefined;
  scans: ScanRow[] | undefined;
  /** The scans are being read (and are to be read). */
  scansPending: boolean;
}) {
  const { can } = useAuth();
  const now = useNow(true, 60_000);
  const canAudit = can("audit:read");
  const audit = useQuery({
    queryKey: ["audit", "home"],
    queryFn: () => api.get<AuditPage>(`/audit?limit=${READ}`),
    enabled: canAudit,
  });
  const targets = useTargets(can("targets:read"));
  const users = useUsers(can("users:read"));

  const targetById = new Map((targets.data ?? []).map((t) => [t.id, t]));
  const nameOfTarget = (id: string | null) => {
    const t = id ? targetById.get(id) : undefined;
    return t ? targetName(t) : null;
  };
  const people = new Map((users.data ?? []).map((u) => [u.email, u.name || u.email]));
  const projectNames = new Map((projects ?? []).map((p) => [p.id, p.name]));
  const scanById = new Map((scans ?? []).map((s) => [s.id, s]));

  const fromAudit = (audit.data?.items ?? [])
    .map((e) => ({
      key: `a${e.id}`,
      text: describeAudit(e, {
        person: (email) => people.get(email) ?? email,
        target: nameOfTarget,
        project: (id) => (id ? (projectNames.get(id) ?? null) : null),
        scan: (id) => scanById.get(id),
      }),
      at: e.created_at,
    }))
    .filter((e): e is { key: string; text: string; at: string } => !!e.text)
    .slice(0, SHOWN);
  // Nothing in the log worth telling (or no access to it): the scans say what ran.
  const fromScans = [...(scans ?? [])]
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
    .slice(0, SHOWN)
    .map((s) => ({ key: `s${s.id}`, ...describeScan(s, nameOfTarget(s.target_id) ?? s.target_hostname) }));
  const lines = fromAudit.length > 0 ? fromAudit : fromScans;
  const loading = (canAudit && audit.isPending) || (fromAudit.length === 0 && scansPending);

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Recent activity"
        actions={
          canAudit ? (
            <Link to="/audit" className="text-xs text-fg-muted hover:text-fg hover:underline">
              Audit log
            </Link>
          ) : (
            <Link to="/scans" className="text-xs text-fg-muted hover:text-fg hover:underline">
              All scans
            </Link>
          )
        }
      />
      {loading ? (
        <div role="status" aria-label="Loading" className="space-y-3 p-3.5">
          <Skeleton className="w-56" />
          <Skeleton className="w-44" />
          <Skeleton className="w-52" />
        </div>
      ) : lines.length === 0 ? (
        <EmptyState icon={History} title="Nothing has happened yet" className="py-8" />
      ) : (
        <ul className="divide-y divide-border">
          {lines.map((l) => (
            <li key={l.key} className="space-y-0.5 px-3.5 py-2.5">
              <p className="text-sm text-fg [overflow-wrap:anywhere]">{l.text}</p>
              <time
                dateTime={l.at}
                title={absoluteTime(l.at)}
                className="block font-mono text-2xs text-fg-subtle tabular-nums"
              >
                {stamp(l.at, now)}
              </time>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
