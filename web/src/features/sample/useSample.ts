import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";

import { useAuth } from "@/features/auth/useAuth";

import { api, type ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Sample } from "@/lib/types";

/** The sample project (GET /sample), for whoever may read projects. */
export function useSample(enabled = true) {
  return useQuery({ queryKey: ["sample"], queryFn: () => api.get<Sample>("/sample"), enabled });
}

/** Removes the sample project with everything under it, in one click. */
export function useRemoveSample(onRemoved?: () => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.del<void>("/sample"),
    onSuccess: () => {
      // Leave its page first; then its project, target, scans and findings
      // are gone from every list.
      onRemoved?.();
      void qc.invalidateQueries();
      toast("Sample project removed", { tone: "success" });
    },
    onError: (e) => toast("The sample project was not removed", { tone: "error", description: (e as ApiError).message }),
  });
}

/** Makes the sample project and goes straight to its first scan: New scan,
 *  with the practice target chosen (its project, for whoever may not scan). */
export function useCreateSample() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  return useMutation({
    mutationFn: () => api.post<Sample>("/sample"),
    onSuccess: (made) => {
      qc.setQueryData(["sample"], made);
      void qc.invalidateQueries();
      toast("Sample project created", { tone: "success", description: "Its practice target is ready to scan." });
      navigate(can("scans:run") && made.target_id ? `/scans?new=1&target=${made.target_id}` : `/projects/${made.project_id}`);
    },
  });
}
