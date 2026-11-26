import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { Panel, PanelHeader, Skeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { describeAudit } from "@/features/home/activity";
import { shortDate, targetName } from "@/features/home/format";
import { api } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import type { AuditEntry, AuditPage, ScanRow, User } from "@/lib/types";
import type { ScanSettingsPayload, SecondApprover, TargetRow } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";

const DECISIONS = new Set(["scan.approve", "scan.reject", "ai.approve", "ai.reject"]);
const SHOWN = 5;

const stamp = (iso: string, now: number) =>
  `${shortDate(iso, now)}, ${new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" })}`;

/** The latest approvals and rejections, from the audit log (audit:read). */
export function DecidedRecently({
  scans,
  targets,
  users,
}: {
  scans: ScanRow[] | undefined;
  targets: TargetRow[] | undefined;
  users: User[] | undefined;
}) {
  const now = useNow(true, 60_000);
  const read = (entity: string) => ({
    queryKey: ["audit", "decisions", entity],
    queryFn: () => api.get<AuditPage>(`/audit?entity_type=${entity}&limit=40`),
  });
  const ofScans = useQuery(read("scan"));
  const ofProposals = useQuery(read("ai_proposal"));
  const targetById = new Map((targets ?? []).map((t) => [t.id, t]));
  const people = new Map((users ?? []).map((u) => [u.email, u.name || u.email]));
  const scanById = new Map((scans ?? []).map((s) => [s.id, s]));
  const entries: AuditEntry[] = [...(ofScans.data?.items ?? []), ...(ofProposals.data?.items ?? [])]
    .filter((e) => DECISIONS.has(e.action))
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
    .slice(0, SHOWN);
  const lines = entries.flatMap((e) => {
    const text = describeAudit(e, {
      person: (email) => people.get(email) ?? email,
      target: (id) => {
        const t = id ? targetById.get(id) : undefined;
        return t ? targetName(t) : null;
      },
      project: () => null,
      scan: (id) => scanById.get(id),
    });
    return text ? [{ id: e.id, text, at: e.created_at }] : [];
  });
  const pending = ofScans.isPending || ofProposals.isPending;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Decided recently"
        actions={
          <Link to="/audit" className="text-xs text-fg-muted hover:text-fg hover:underline">
            Audit log
          </Link>
        }
      />
      {pending ? (
        <div role="status" aria-label="Loading" className="space-y-3 p-3.5">
          <Skeleton className="w-48" />
          <Skeleton className="w-40" />
        </div>
      ) : lines.length === 0 ? (
        <p className="px-3.5 py-3 text-sm text-fg-muted">No decision yet.</p>
      ) : (
        <ul className="divide-y divide-border">
          {lines.map((l) => (
            <li key={l.id} className="space-y-0.5 px-3.5 py-2.5">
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

const POLICY: Record<SecondApprover, string> = {
  off: "One approver per plan, who may be the person who asked.",
  destructive: "State-changing plans need a second person. Other plans: one approver.",
  always: "Every plan needs a second person: whoever asked cannot approve it.",
};

/** Who may approve a plan, in a line (scans:run reads it). */
export function ApprovalPolicy() {
  const { can } = useAuth();
  const settings = useQuery({
    queryKey: ["scan-settings"],
    queryFn: () => api.get<ScanSettingsPayload>("/system/scan-settings"),
    enabled: can("scans:run"),
  });
  if (!can("scans:run")) return null;
  const policy = settings.data?.settings.second_approver;
  return (
    <Panel className="overflow-hidden">
      <PanelHeader title="Approval policy" />
      <div className="space-y-2 px-3.5 py-3">
        {policy ? (
          <p className="text-sm text-fg-muted">{POLICY[policy] ?? POLICY.off}</p>
        ) : settings.isError ? (
          <p className="text-sm text-fg-muted">Couldn't read the policy.</p>
        ) : (
          <Skeleton className="w-56" />
        )}
        {can("system:manage") && (
          <Link
            to="/system/scan-configuration"
            className="block text-xs font-medium text-accent-text hover:text-fg hover:underline"
          >
            Change in Scan configuration
          </Link>
        )}
      </div>
    </Panel>
  );
}
