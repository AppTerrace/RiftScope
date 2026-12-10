import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";

import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Me } from "@/lib/types";
import { clearDrafts } from "@/lib/useDraft";
import { AuthContext, type AuthValue } from "./auth-context";

async function fetchMe(): Promise<Me | null> {
  try {
    return await api.get<Me>("/auth/me");
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return null;
    throw e;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ["me"], queryFn: fetchMe, retry: false, staleTime: 30_000 });
  const user = query.data ?? null;

  const value: AuthValue = {
    user,
    isLoading: query.isLoading,
    can: (permission) => user?.permissions.includes(permission) ?? false,
    refetch: query.refetch,
    logout: async () => {
      try {
        await api.post("/auth/logout");
      } catch (e) {
        // The session cookie is still set, so nothing is cleared here: saying
        // "signed out" would be false. Callers fire this from menus and do not
        // await it, so the failure is reported here.
        toast("Couldn't sign out", {
          tone: "error",
          description: `You are still signed in. ${e instanceof Error ? e.message : "Try again."}`,
        });
        return;
      }
      qc.setQueryData(["me"], null);
      clearDrafts();
      // Drop everything the signed-out user loaded, so the next person to sign
      // in on this browser never sees it flash by from the cache.
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" && q.queryKey[0] !== "auth-config" });
    },
  };
  return <AuthContext value={value}>{children}</AuthContext>;
}
