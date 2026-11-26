import { useQuery } from "@tanstack/react-query";

import { scanPollInterval } from "@/features/scans/queue";
import { api } from "@/lib/api";
import type { ScanRow, User } from "@/lib/types";
import type { AiProposal, TargetRow } from "@/lib/types_ext";

/** Every scan the person can see, newest first (`GET /scans`): Home and the
 *  inbox read from it the plans that wait for approval. Shared with the rest
 *  of the app under this key, so an approval anywhere refreshes it. */
export const SCANS_KEY = ["scans"] as const;
export const PENDING_PROPOSALS_KEY = ["ai-proposals", "pending"] as const;

/** `follow`: read again quickly while a scan is under way (a page that shows
 *  its status). Without it, once a minute: enough for a count. */
export function useScans(enabled: boolean, { follow = true }: { follow?: boolean } = {}) {
  return useQuery({
    queryKey: SCANS_KEY,
    queryFn: () => api.get<ScanRow[]>("/scans"),
    enabled,
    refetchInterval: follow ? (q) => scanPollInterval(q.state.data) : 60_000,
  });
}

/** The AI proposals no one has decided yet (`GET /ai/proposals?status=pending`).
 *  Listing them takes ai:propose; deciding them, ai:approve. */
export function usePendingProposals(enabled: boolean, { every = 30_000 }: { every?: number } = {}) {
  return useQuery({
    queryKey: PENDING_PROPOSALS_KEY,
    queryFn: () => api.get<AiProposal[]>("/ai/proposals?status=pending&limit=200"),
    enabled,
    refetchInterval: every,
  });
}

export function useTargets(enabled: boolean) {
  return useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets"), enabled });
}

/** The team, to name who asked for a plan or made a decision (users:read). */
export function useUsers(enabled: boolean) {
  return useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users"), enabled });
}
