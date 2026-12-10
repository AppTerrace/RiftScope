import { useQueries, useQuery } from "@tanstack/react-query";

import { planShape, proposalKinds, type ApprovalItem, type ApprovalKind } from "@/features/approvals/items";
import { useSchedules, useScans, useTargets, useUsers } from "@/features/approvals/queries";
import { planAgainPath } from "@/features/approvals/decisions";
import { cadenceWords } from "@/features/approvals/schedule";
import type { DecidedScan, RetestedFinding } from "@/features/approvals/types";
import { useApprovalItems } from "@/features/approvals/usePendingApprovals";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { targetPath } from "@/lib/nav";
import { targetState } from "@/lib/targetState";
import type { FindingRow, FindingSummary, FindingViewCounts, Severity, SystemState } from "@/lib/types";
import type { Pentest } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";
import { nextRun, nextRunWords, WAITING_FOR_RETEST } from "./developer";
import { capitalize, fmt, plural, scanName, severityWords, SEVERITIES, targetName } from "./format";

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

/** A developer's own queue in numbers: what Home's line says. */
export interface MineCounts {
  /** Fixes whose retest still saw the issue (or that came back). */
  failed: number;
  /** Every open finding assigned to them, not only those shown. */
  assigned: number;
  /** Claimed fixes that wait for a retest. */
  claimed: number;
}

/** How long a rejected plan stays on its author's Home. */
const REJECTION_DAYS = 7;
const DAY = 86400_000;

/** The tone of a set of findings: its most severe. */
const top = (counts: Partial<Record<Severity, number>>): NeedTone =>
  SEVERITIES.find((s) => (counts[s] ?? 0) > 0) ?? "neutral";

const bySeverity = (rows: readonly Pick<FindingRow, "severity">[]) => {
  const out: Partial<Record<Severity, number>> = {};
  for (const f of rows) out[f.severity] = (out[f.severity] ?? 0) + 1;
  return out;
};

/** The latest of some moments. */
const newest = (isos: string[]) => isos.reduce((a, b) => (Date.parse(b) > Date.parse(a) ? b : a));

const listed = (names: string[], max = 2) =>
  names.length <= max ? names.join(", ") : `${names.slice(0, max).join(", ")} and ${fmt(names.length - max)} more`;

/** "Shipment tracking and Depot gateway", "a, b and 2 more". */
const andNames = (names: string[]) =>
  names.length === 2 ? `${names[0]} and ${names[1]}` : listed(names);

/** The plans of `me` that were rejected lately and not planned again since:
 *  each needs its author, to read why and plan it again. */
export function rejectedPlans(scans: readonly DecidedScan[], me: string, now: number): DecidedScan[] {
  const mine = scans.filter((s) => s.requested_by === me);
  return mine.filter((s) => {
    if (s.status !== "rejected" || !s.finished_at) return false;
    const at = Date.parse(s.finished_at);
    return (
      now - at < REJECTION_DAYS * DAY &&
      !mine.some((o) => o.target_id === s.target_id && o.id !== s.id && Date.parse(o.created_at) > at)
    );
  });
}

/** The fixes of a developer that failed: reopened, most severe first. */
export const failedFixes = (rows: readonly RetestedFinding[]) => rows.filter((f) => f.status === "reopened");

/** What needs the signed-in person, built for what their role can act on —
 *  never a list they could only read: decisions for whoever may take them
 *  (one row per kind, each opening its tab of Approvals), a plan of theirs
 *  that was rejected, findings to triage, claimed fixes to retest, the next
 *  round of a pentest; and for a developer, fixes that failed their retest
 *  first, then everything assigned to them. A client viewer has no queue. */
export function useNeedsYou(): {
  items: NeedItem[];
  isLoading: boolean;
  mine: MineCounts;
  /** A source of the list could not be read: what it shows is not all of it,
   *  and an empty list is not "nothing needs you". */
  failed?: { error: unknown; refetch: () => void };
} {
  const { user, can } = useAuth();
  const now = useNow(true, 60_000);
  const developer = user?.role === "Developer";
  const canRun = can("scans:run");
  const canTriage = can("findings:triage");
  const canFindings = can("findings:read");
  const staff = !!user && user.role !== "ClientViewer";

  const approvals = useApprovalItems();
  const scans = useScans(staff && can("targets:read"), { follow: false });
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
  const hasMine = staff && (v?.mine ?? 0) > 0;
  const mine = useMineFindings(hasMine);
  // When a developer's claimed fix is checked again: the next scan of its target.
  const allSchedules = useSchedules(developer && can("targets:read"));
  // By severity, all of them: the list shows at most a hundred.
  const mineSummary = useQuery({
    queryKey: ["findings", "summary", { view: "mine" }],
    queryFn: () => api.get<FindingSummary>("/findings/summary?view=mine"),
    enabled: hasMine,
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

  const none = { failed: 0, assigned: 0, claimed: 0 };
  if (!staff || !user) return { items: [], isLoading: false, mine: none };

  const people = new Map((users.data ?? []).map((u) => [u.id, u.name || u.email]));
  const targetById = new Map((targets.data ?? []).map((t) => [t.id, t]));
  const nameOf = (id: string, fallback: string) => {
    const t = targetById.get(id);
    return t ? targetName(t) : fallback;
  };
  const items: NeedItem[] = [];
  const mineRows = hasMine ? (mine.data ?? []) : [];
  const failed = failedFixes(mineRows);
  const claimed = mineRows.filter((f) => WAITING_FOR_RETEST.has(f.status));
  const counts: MineCounts = { failed: failed.length, assigned: hasMine ? (v?.mine ?? 0) : 0, claimed: claimed.length };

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

  if (developer) {
    // A fix that did not hold comes first: it is theirs to pick up again.
    for (const f of failed.slice(0, 3)) {
      const retested = f.retest_reproduced === true && !!f.last_retest_at;
      items.push({
        id: `failed-${f.id}`,
        tone: "danger",
        title: retested ? `A fix you claimed failed its retest: ${f.title}` : `Reopened: ${f.title}`,
        detail: [f.target_label || f.target_hostname, retested ? "the retest still sees it" : "seen again"]
          .filter(Boolean)
          .join(" · "),
        at: retested ? f.last_retest_at : f.last_seen_at,
        action: "Open",
        to: `/findings/${f.id}`,
      });
    }
    if (failed.length > 3) {
      items.push({
        id: "failed-more",
        tone: "danger",
        title: `${fmt(failed.length - 3)} more fixes failed or came back`,
        detail: listed(failed.slice(3).map((f) => f.title), 1),
        action: "Open the list",
        to: "/findings?view=mine",
      });
    }
  }

  // A plan of theirs that was rejected: why, and planning it again.
  if (canRun) {
    for (const s of rejectedPlans(scans.data ?? [], user.id, now).slice(0, 3)) {
      const target = nameOf(s.target_id, s.target_hostname);
      const what = s.pentest_id && s.round ? `pentest round ${s.round}` : scanName(s);
      const by = s.decided_by_name || "a reviewer";
      const note = s.decision_note.trim();
      items.push({
        id: `rejected-${s.id}`,
        tone: "neutral",
        title: `Your ${what} of ${target} was rejected`,
        detail: note ? `${capitalize(by)}: “${note}”` : `Rejected by ${by}, with no reason given`,
        at: s.finished_at,
        action: "Plan again",
        to: planAgainPath(s.target_id),
      });
    }
  }

  // Decisions: the Approvals page's own list, a row per kind, each opening its tab.
  const decide = approvals.items.filter((i) => !i.waiting);
  const ofKind = <K extends ApprovalKind>(k: K) => decide.filter((i) => i.kind === k);
  const plans = ofKind("scan").flatMap((i) => ("scan" in i ? [i.scan] : []));
  if (plans.length > 0) {
    const first = plans[0]!;
    const asker = first.requested_by === user.id ? "you" : first.requested_by_name || people.get(first.requested_by);
    items.push({
      id: "plans",
      tone: "accent",
      title: `Approve ${plural(plans.length, "scan plan")}`,
      detail:
        plans.length === 1
          ? [nameOf(first.target_id, first.target_hostname), planShape(first), asker ? `asked by ${asker}` : null]
              .filter(Boolean)
              .join(" · ")
          : listed([...new Set(plans.map((s) => nameOf(s.target_id, s.target_hostname)))]),
      at: newest(plans.map((s) => s.created_at)),
      action: "Review",
      to: "/approvals?kind=scan",
    });
  }
  const rounds = ofKind("round");
  if (rounds.length > 0) {
    const names = rounds.flatMap((i) => ("scan" in i ? [nameOf(i.scan.target_id, i.scan.target_hostname)] : []));
    items.push({
      id: "rounds",
      tone: "accent",
      title: `Approve ${plural(rounds.length, "pentest round")}`,
      detail: names.length > 0 ? listed([...new Set(names)]) : "Rounds the round designer proposes",
      at: newest(rounds.map((i) => i.at)),
      action: "Review",
      to: "/approvals?kind=round",
    });
  }
  const letters = ofKind("letter").flatMap((i) => ("letter" in i ? [i.letter] : []));
  if (letters.length > 0) {
    const names = letters.flatMap((l) => l.targets.map((t) => t.label || t.hostname));
    items.push({
      id: "letters",
      tone: "accent",
      title: `Approve ${plural(letters.length, "authorization letter")}`,
      detail: [listed([...new Set(names)]), letters.length === 1 ? `uploaded by ${letters[0]!.uploaded_by_name}` : null]
        .filter(Boolean)
        .join(" · "),
      at: newest(letters.map((l) => l.uploaded_at)),
      action: "Review",
      to: "/approvals?kind=letter",
    });
  }
  const schedules = ofKind("schedule").flatMap((i) => ("schedule" in i ? [i.schedule] : []));
  if (schedules.length > 0) {
    const first = schedules[0]!;
    items.push({
      id: "schedules",
      tone: "accent",
      title: `Approve ${plural(schedules.length, "schedule")}`,
      detail:
        schedules.length === 1
          ? `${first.target_label || first.target_hostname} · ${cadenceWords(first, now)}`
          : listed([...new Set(schedules.map((s) => s.target_label || s.target_hostname))]),
      at: newest(schedules.map((s) => s.updated_at)),
      action: "Review",
      to: "/approvals?kind=schedule",
    });
  }
  const asked = ofKind("ai").flatMap((i) => ("proposal" in i ? [i.proposal] : []));
  if (asked.length > 0) {
    items.push({
      id: "proposals",
      tone: "accent",
      title: `Review ${plural(asked.length, "AI proposal")}`,
      detail: capitalize(proposalKinds(asked)),
      at: newest(asked.map((p) => p.created_at)),
      action: "Review",
      to: "/approvals?kind=ai",
    });
  }

  // Verified, and left in draft by whoever verified it: nothing can be planned
  // on it until someone who may marks it ready.
  if (can("targets:manage")) {
    const unready = (targets.data ?? []).filter((t) => targetState(t).key === "not_marked_ready");
    if (unready.length > 0) {
      const only = unready.length === 1 ? unready[0]! : null;
      items.push({
        id: "not-ready",
        tone: "accent",
        title: only ? `Mark ${targetName(only)} ready to scan` : `Mark ${fmt(unready.length)} verified targets ready to scan`,
        detail: only ? "Verified · not marked ready, so it cannot be scanned yet" : listed(unready.map(targetName)),
        action: only ? "Open" : "Open the list",
        to: only ? `/targets/${only.id}?tab=settings` : "/targets?filter=not_scannable",
      });
    }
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

  // Assigned to them: every one, in one row that opens their list.
  if (hasMine && v) {
    const severities = mineSummary.data?.by_severity ?? bySeverity(mineRows);
    const where = [...new Set(mineRows.map((f) => f.target_label || f.target_hostname))];
    items.push({
      id: "mine",
      tone: top(severities),
      title: `${plural(v.mine, "finding")} assigned to you`,
      detail: [severityWords(severities), where.length > 0 ? andNames(where) : null].filter(Boolean).join(" · "),
      action: "Open the list",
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

  // What waits for someone else: shown, not counted.
  items.push(...waitingRows(approvals.items));
  if (developer && claimed.length > 0) {
    const first = claimed[0]!;
    const target = first.target_label || first.target_hostname;
    const next = nextRunWords(target, nextRun(first.target_id, allSchedules.data ?? [], scans.data ?? [], now));
    items.push({
      id: "claimed",
      tone: "waiting",
      title:
        claimed.length === 1
          ? "Your claimed fix waits for a retest"
          : `${fmt(claimed.length)} fixes you claimed wait for a retest`,
      detail: [listed(claimed.map((f) => f.title), 1), next].filter(Boolean).join(" · "),
      action: claimed.length === 1 ? "Open" : "Open the list",
      to: claimed.length === 1 ? `/findings/${claimed[0]!.id}` : "/findings?view=mine",
      waiting: true,
    });
  }

  const isLoading =
    (can("targets:read") && scans.isPending) ||
    approvals.isLoading ||
    (canFindings && views.isPending) ||
    (hasMine && mine.isPending);
  // What could not be read, first of the sources the list is made from.
  const broken = [
    approvals.failed,
    can("targets:read") && scans.isError ? scans : undefined,
    canFindings && views.isError ? views : undefined,
    hasMine && mine.isError ? mine : undefined,
  ].find((q) => !!q);
  const unread = broken
    ? {
        error: broken.error as unknown,
        refetch: () => {
          void approvals.failed?.refetch();
          if (scans.isError) void scans.refetch();
          if (views.isError) void views.refetch();
          if (mine.isError) void mine.refetch();
        },
      }
    : undefined;
  return { items, isLoading, mine: counts, failed: unread };
}

/** The decisions that wait for someone else: a plan or schedule of theirs
 *  the approval policy gives to a second person, a letter they uploaded. */
function waitingRows(items: readonly ApprovalItem[]): NeedItem[] {
  const out: NeedItem[] = [];
  const plans = items.filter((i) => i.waiting && (i.kind === "scan" || i.kind === "round" || i.kind === "schedule"));
  if (plans.length > 0) {
    out.push({
      id: "waiting-plans",
      tone: "waiting",
      title:
        plans.length === 1
          ? `Your ${plans[0]!.kind === "schedule" ? "schedule" : "plan"} waits for a second approver`
          : `${fmt(plans.length)} of your plans wait for a second approver`,
      detail: "The approval policy needs someone other than you to approve it",
      at: newest(plans.map((i) => i.at)),
      action: "View",
      to: `/approvals?kind=${plans[0]!.kind}`,
      waiting: true,
    });
  }
  const letters = items.filter((i) => i.waiting && i.kind === "letter");
  if (letters.length > 0) {
    out.push({
      id: "waiting-letters",
      tone: "waiting",
      title:
        letters.length === 1
          ? "A letter waits for another Lead or Admin"
          : `${fmt(letters.length)} letters wait for another Lead or Admin`,
      detail: "You uploaded it, or added a target it covers",
      at: newest(letters.map((i) => i.at)),
      action: "View",
      to: "/approvals?kind=letter",
      waiting: true,
    });
  }
  return out;
}

/** The open findings assigned to the signed-in person, most severe first
 *  (`GET /findings?view=mine`): a hundred at most; the count is the view's. */
export function useMineFindings(enabled: boolean) {
  return useQuery({
    queryKey: ["findings", "list", { view: "mine" }],
    queryFn: () => api.get<RetestedFinding[]>("/findings?view=mine&sort=severity&dir=desc&limit=100"),
    enabled,
  });
}
