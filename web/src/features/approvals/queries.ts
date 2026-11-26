import { useQuery } from "@tanstack/react-query";

import { scanPollInterval } from "@/features/scans/queue";
import { api } from "@/lib/api";
import type { Project, User } from "@/lib/types";
import type { AiProposal, TargetRow } from "@/lib/types_ext";
import type { DecidedScan, LetterReview, ScheduleRow } from "./types";

/** Every scan the person can see, newest first (`GET /scans`): Home and the
 *  inbox read from it the plans that wait for approval. Shared with the rest
 *  of the app under this key, so an approval anywhere refreshes it. */
export const SCANS_KEY = ["scans"] as const;
export const PENDING_PROPOSALS_KEY = ["ai-proposals", "pending"] as const;
export const LETTERS_KEY = ["letters", "in_review"] as const;
export const WAITING_SCHEDULES_KEY = ["schedules", "awaiting_approval"] as const;
export const SCHEDULES_KEY = ["schedules", "all"] as const;

/** `follow`: read again quickly while a scan is under way (a page that shows
 *  its status). Without it, once a minute: enough for a count. */
export function useScans(enabled: boolean, { follow = true }: { follow?: boolean } = {}) {
  return useQuery({
    queryKey: SCANS_KEY,
    queryFn: () => api.get<DecidedScan[]>("/scans"),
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

/** Authorization letters waiting for a second reviewer (targets:verify). */
export function useLetters(enabled: boolean, { every = 60_000 }: { every?: number } = {}) {
  return useQuery({
    queryKey: LETTERS_KEY,
    queryFn: () => api.get<LetterReview[]>("/letters?state=in_review"),
    enabled,
    refetchInterval: every,
  });
}

/** Schedules switched on whose standing approval does not hold: they run
 *  only once a person approves them (scans:run decides them). */
export function useWaitingSchedules(enabled: boolean, { every = 60_000 }: { every?: number } = {}) {
  return useQuery({
    queryKey: WAITING_SCHEDULES_KEY,
    queryFn: () => api.get<ScheduleRow[]>("/schedules?state=awaiting_approval"),
    enabled,
    refetchInterval: every,
  });
}

/** Every schedule the person can see (targets:read): when a target runs next. */
export function useSchedules(enabled: boolean) {
  return useQuery({ queryKey: SCHEDULES_KEY, queryFn: () => api.get<ScheduleRow[]>("/schedules"), enabled });
}

export function useTargets(enabled: boolean) {
  return useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets"), enabled });
}

/** The projects the person can see: a card names its project, client and window. */
export function useProjects(enabled: boolean) {
  return useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects"), enabled });
}

/** The team, to name who asked for a plan or made a decision (users:read). */
export function useUsers(enabled: boolean) {
  return useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users"), enabled });
}
