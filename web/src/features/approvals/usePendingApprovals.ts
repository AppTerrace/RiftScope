import { useAuth } from "@/features/auth/useAuth";
import { approvalItems, countByKind, type ApprovalItem, type ApprovalKind } from "./items";
import { useLetters, usePendingProposals, useScans, useWaitingSchedules } from "./queries";

/** Every decision waiting in the inbox for the signed-in person, as the
 *  Approvals page lists them: scan plans and schedules (scans:run),
 *  authorization letters (targets:verify) and AI proposals (ai:approve, and
 *  the permission of the change). What waits for someone else — their own
 *  plan, when the approval policy asks for a second person, or a letter they
 *  uploaded — is in the list, marked, and not counted.
 *
 *  Read once a minute unless a page reads faster: a badge on the menu, on
 *  every page, needs no more. A role that decides nothing asks the API nothing. */
export function useApprovalItems({ every = 60_000, follow = false }: { every?: number; follow?: boolean } = {}): {
  items: ApprovalItem[];
  counts: Record<ApprovalKind | "all", number>;
  isLoading: boolean;
  failed: { error: unknown; refetch: () => unknown } | undefined;
} {
  const { can, user } = useAuth();
  const plans = can("scans:run");
  const letters = can("targets:verify");
  const proposals = can("ai:approve") && can("ai:propose");
  const scansQ = useScans(plans, { follow });
  const proposalsQ = usePendingProposals(proposals, { every: Math.min(every, 60_000) });
  const lettersQ = useLetters(letters, { every });
  const schedulesQ = useWaitingSchedules(plans, { every });
  const items = approvalItems(
    {
      scans: plans ? scansQ.data : [],
      proposals: proposals ? proposalsQ.data : [],
      letters: letters ? lettersQ.data : [],
      schedules: plans ? schedulesQ.data : [],
    },
    can,
    user?.id,
  );
  // What one source failed to say is missing from the list; the others still show.
  const failed = [plans && scansQ, proposals && proposalsQ].find((q) => q && q.isError) || undefined;
  return {
    items,
    counts: countByKind(items),
    isLoading:
      (plans && scansQ.isPending) ||
      (proposals && proposalsQ.isPending) ||
      (letters && lettersQ.isPending) ||
      (plans && schedulesQ.isPending),
    failed: failed ? { error: failed.error, refetch: failed.refetch } : undefined,
  };
}

/** How many decisions wait for the signed-in person: the same count as the
 *  Approvals page's "All" tab, for the badge on the menu. */
export function usePendingApprovals(): { count: number; isLoading: boolean } {
  const { counts, isLoading } = useApprovalItems();
  return { count: counts.all, isLoading };
}
