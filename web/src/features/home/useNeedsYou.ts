import { useQueries, useQuery } from "@tanstack/react-query";

import { approvalItems, planShape, proposalKinds } from "@/features/approvals/items";
import { usePendingProposals, useScans, useTargets, useUsers } from "@/features/approvals/queries";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { FINDING_STATUS } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import type { FindingRow, FindingSummary, FindingViewCounts, Severity, SystemState } from "@/lib/types";
import type { Pentest } from "@/lib/types_ext";
import { capitalize, fmt, plural, severityWords, SEVERITIES, targetName } from "./format";

export type NeedTone = "accent" | "danger" | Severity | "neutral" | "waiting";

/** One thing on the signed-in person's plate, with the one action it takes. */
export interface NeedItem {
  id: string;
  tone: NeedTone;
  title: string;
  detail: string;
  /** When it came up, if that says something. */
  at?: string | null;
  action: string;
  to: string;
  /** Waits for someone else: shown, not counted as needing them. */
  waiting?: boolean;
}

/** Findings a developer is shown one by one, before "all of them". */
export const MINE_SHOWN = 5;

const WAITING_FOR_RETEST = new Set(["fix_claimed", "retest"]);

/** The tone of a set of findings: its most severe. */
const top = (counts: Partial<Record<Severity, number>>): NeedTone =>
  SEVERITIES.find((s) => (counts[s] ?? 0) > 0) ?? "neutral";

const bySeverity = (rows: readonly FindingRow[]) => {
  const out: Partial<Record<Severity, number>> = {};
  for (const f of rows) out[f.severity] = (out[f.severity] ?? 0) + 1;
  return out;
};

/** The latest of some moments. */
const newest = (isos: string[]) => isos.reduce((a, b) => (Date.parse(b) > Date.parse(a) ? b : a));

const listed = (names: string[], max = 2) =>
  names.length <= max ? names.join(", ") : `${names.slice(0, max).join(", ")} and ${fmt(names.length - max)} more`;

/** What needs the signed-in person, built for what their role can act on —
 *  never a list they could only read: scan plans for whoever may approve
 *  them, AI proposals for whoever may accept them, findings to triage for a
 *  lead or an admin (findings:triage; a tester has none), claimed fixes for
 *  whoever can retest, the next round of a pentest for whoever can plan one,
 *  and for a developer the findings assigned to them. A client viewer has no
 *  queue (empty). */
export function useNeedsYou(): { items: NeedItem[]; isLoading: boolean; mineTotal: number } {
  const { user, can } = useAuth();
  const developer = user?.role === "Developer";
  const canRun = can("scans:run");
  const canTriage = can("findings:triage");
  const canFindings = can("findings:read");
  const canProposals = can("ai:approve") && can("ai:propose");
  const staff = user?.role !== "ClientViewer";

  const scans = useScans(staff && can("targets:read"));
  const proposals = usePendingProposals(staff && canProposals);
  const targets = useTargets(staff && can("targets:read"));
  const users = useUsers(staff && can("users:read"));
  const halt = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
    enabled: staff && canRun,
  });
  const views = useQuery({
    queryKey: ["findings", "views"],
    queryFn: () => api.get<FindingViewCounts>("/findings/views"),
    enabled: staff && canFindings,
  });
  const v = views.data;
  // Triage is a tester's, lead's or admin's queue; a developer's is what is assigned to them.
  const triageOn = staff && canTriage && !developer && (v?.triage ?? 0) > 0;
  const triageSummary = useQuery({
    queryKey: ["findings", "summary", { view: "triage" }],
    queryFn: () => api.get<FindingSummary>("/findings/summary?view=triage"),
    enabled: triageOn,
  });
  // The latest of them, to say where they are and when they were seen.
  const triageLatest = useQuery({
    queryKey: ["findings", "list", { view: "triage", latest: 100 }],
    queryFn: () => api.get<FindingRow[]>("/findings?view=triage&sort=last_seen&dir=desc&limit=100"),
    enabled: triageOn,
  });
  const retest = useQuery({
    queryKey: ["findings", "list", { view: "retest", newest: 3 }],
    queryFn: () => api.get<FindingRow[]>("/findings?view=retest&sort=last_seen&dir=desc&limit=3"),
    enabled: staff && canRun && (v?.retest ?? 0) > 0,
  });
  const mine = useQuery({
    queryKey: ["findings", "list", { view: "mine" }],
    queryFn: () => api.get<FindingRow[]>("/findings?view=mine&sort=severity&dir=desc&limit=100"),
    enabled: staff && (v?.mine ?? 0) > 0,
  });

  // A pentest whose last round is over can have its next one designed. Its
  // rounds are scans: the targets they ran on are the ones to ask about.
  const pentestTargets = canRun
    ? [...new Set((scans.data ?? []).filter((s) => s.pentest_id).map((s) => s.target_id))]
    : [];
  const pentests = useQueries({
    queries: pentestTargets.map((id) => ({
      queryKey: ["pentests", id],
      queryFn: () => api.get<Pentest[]>(`/targets/${id}/pentests`),
    })),
  });

  if (!staff || !user) return { items: [], isLoading: false, mineTotal: 0 };

  const people = new Map((users.data ?? []).map((u) => [u.id, u.name || u.email]));
  const targetById = new Map((targets.data ?? []).map((t) => [t.id, t]));
  const nameOf = (id: string, fallback: string) => {
    const t = targetById.get(id);
    return t ? targetName(t) : fallback;
  };
  const items: NeedItem[] = [];

  if (canRun && halt.data?.scanning_halted) {
    items.push({
      id: "halted",
      tone: "danger",
      title: "Scanning is halted",
      detail: halt.data.halt_reason || "The kill switch is engaged: no scan runs until it is released.",
      at: halt.data.halted_at,
      action: "Review",
      to: "/scans",
    });
  }

  // Decisions: the same list the Approvals page shows.
  const decisions = approvalItems(scans.data, proposals.data, can);
  const plans = decisions.flatMap((d) => (d.scan ? [d.scan] : []));
  if (plans.length > 0) {
    const first = plans[0]!;
    const asker = first.requested_by === user.id ? "you" : people.get(first.requested_by);
    items.push({
      id: "plans",
      tone: "accent",
      title: `Approve ${plural(plans.length, "scan plan")}`,
      detail:
        plans.length === 1
          ? [
              nameOf(first.target_id, first.target_hostname),
              first.pentest_id && first.round ? `Round ${first.round}` : null,
              planShape(first),
              asker ? `asked by ${asker}` : null,
            ]
              .filter(Boolean)
              .join(" · ")
          : listed([...new Set(plans.map((s) => nameOf(s.target_id, s.target_hostname)))]),
      at: newest(plans.map((s) => s.created_at)),
      action: "Review",
      to: "/approvals",
    });
  }
  const asked = decisions.flatMap((d) => (d.proposal ? [d.proposal] : []));
  if (asked.length > 0) {
    items.push({
      id: "proposals",
      tone: "accent",
      title: `Review ${plural(asked.length, "AI proposal")}`,
      detail: capitalize(proposalKinds(asked)),
      at: newest(asked.map((p) => p.created_at)),
      action: "Review",
      to: "/approvals",
    });
  }

  if (triageOn && v) {
    const latest = triageLatest.data ?? [];
    const counts = triageSummary.data?.by_severity ?? {};
    const where = [...new Set(latest.map((f) => f.target_label || f.target_hostname))];
    items.push({
      id: "triage",
      tone: top(counts),
      title: `Triage ${plural(v.triage, "finding")}`,
      detail: [severityWords(counts), where.length > 0 ? `on ${listed(where)}` : ""].filter(Boolean).join(" · ") || "Open and reopened findings",
      at: latest[0]?.last_seen_at ?? null,
      action: "Triage",
      to: "/findings?view=triage",
    });
  }

  if (canRun && v && v.retest > 0) {
    const rows = retest.data ?? [];
    const first = rows[0];
    items.push({
      id: "retest",
      tone: "high",
      title: `Retest ${plural(v.retest, "claimed fix", "claimed fixes")}`,
      detail: !first
        ? "Fixes a developer says are done"
        : v.retest === 1
          ? first.assignee_name && first.status === "fix_claimed"
            ? `${first.title} · fix claimed by ${first.assignee_name}`
            : first.title
          : `${first.title} and ${fmt(v.retest - 1)} more`,
      action: "Retest",
      to: "/findings?view=retest",
    });
  }

  // Assigned to them. A developer is shown each, most severe first; anyone
  // else who has some, how many.
  const mineRows = (v?.mine ?? 0) > 0 ? (mine.data ?? []) : [];
  const toFix = mineRows.filter((f) => !WAITING_FOR_RETEST.has(f.status));
  const claimed = mineRows.filter((f) => WAITING_FOR_RETEST.has(f.status));
  if (developer) {
    for (const f of toFix.slice(0, MINE_SHOWN)) {
      items.push({
        id: `finding-${f.id}`,
        tone: f.severity,
        title: f.title,
        detail: [capitalize(f.severity), f.target_label || f.target_hostname, FINDING_STATUS[f.status].label].join(" · "),
        at: f.last_seen_at,
        action: "Open",
        to: `/findings/${f.id}`,
      });
    }
  } else if (toFix.length > 0) {
    items.push({
      id: "mine",
      tone: top(bySeverity(toFix)),
      title: `${plural(toFix.length, "finding")} assigned to you`,
      detail: severityWords(bySeverity(toFix)),
      action: "Open",
      to: "/findings?view=mine",
    });
  }

  if (canRun) {
    for (const [i, q] of pentests.entries()) {
      const targetId = pentestTargets[i]!;
      for (const p of q.data ?? []) {
        const ready =
          p.status === "open" &&
          !p.waiting_round &&
          !p.proposal &&
          !p.blocked &&
          (p.families ?? []).some((f) => f.suggested) &&
          p.rounds.length > 0;
        const t = targetById.get(targetId);
        if (!ready || !t || t.project_status === "closed") continue;
        const found = p.rounds.reduce((n, r) => n + r.findings_new, 0);
        const last = p.rounds.at(-1);
        items.push({
          id: `pentest-${p.id}`,
          tone: "neutral",
          title: `Plan pentest round ${p.next_round ?? p.rounds.length + 1}`,
          detail: `${targetName(t)} · ${plural(p.rounds.length, "round")} done · ${plural(found, "finding")} so far`,
          at: last?.finished_at ?? last?.started_at ?? null,
          action: "Plan round",
          to: targetPath(t.project_id, t.id),
        });
      }
    }
  }

  if (developer && claimed.length > 0) {
    items.push({
      id: "claimed",
      tone: "waiting",
      title:
        claimed.length === 1
          ? "Your claimed fix waits for a retest"
          : `${fmt(claimed.length)} fixes you claimed wait for a retest`,
      detail: listed(claimed.map((f) => f.title), 1),
      action: "View",
      to: claimed.length === 1 ? `/findings/${claimed[0]!.id}` : "/findings?view=mine",
      waiting: true,
    });
  }

  const isLoading =
    (can("targets:read") && scans.isPending) ||
    (canProposals && proposals.isPending) ||
    (canFindings && views.isPending) ||
    (developer && (v?.mine ?? 0) > 0 && mine.isPending);
  return { items, isLoading, mineTotal: toFix.length };
}
