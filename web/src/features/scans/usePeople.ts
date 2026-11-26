import { useQuery } from "@tanstack/react-query";

import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import type { Person } from "./scanWords";

/** The team by name and role (GET /assignees), to say who may allow what a
 *  project does not. Asked only by those who may read it (findings:triage:
 *  Admins, Leads and Testers); for anyone else it stays empty. */
export function usePeople() {
  const { can } = useAuth();
  return useQuery({
    queryKey: ["assignees"],
    queryFn: () => api.get<Person[]>("/assignees"),
    enabled: can("findings:triage"),
    staleTime: 5 * 60_000,
  });
}
