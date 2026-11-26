import { useAuth } from "@/features/auth/useAuth";
import { approvalItems } from "./items";
import { usePendingProposals, useScans } from "./queries";

/** How many decisions wait for the signed-in person: scan plans they may
 *  approve (scans:run) and AI proposals they may accept (ai:approve, and the
 *  permission of the change). The same count as the Approvals page's "All"
 *  tab; a role that decides nothing gets 0 and asks the API nothing.
 *
 *  Read once a minute: it is meant for a badge on the menu, which is on
 *  every page. A page that shows the scans themselves reads them faster. */
export function usePendingApprovals(): { count: number; isLoading: boolean } {
  const { can } = useAuth();
  const plans = can("scans:run");
  const proposals = can("ai:approve") && can("ai:propose");
  const scansQ = useScans(plans, { follow: false });
  const proposalsQ = usePendingProposals(proposals, { every: 60_000 });
  const count = approvalItems(plans ? scansQ.data : [], proposals ? proposalsQ.data : [], can).length;
  return {
    count,
    isLoading: (plans && scansQ.isPending) || (proposals && proposalsQ.isPending),
  };
}
