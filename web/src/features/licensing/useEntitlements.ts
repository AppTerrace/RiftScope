import { useQuery } from "@tanstack/react-query";
import { use, useMemo } from "react";

import { AuthContext } from "@/features/auth/auth-context";
import { api, ApiError } from "@/lib/api";
import type { Edition, Entitlements, Feature, LimitKey, LimitUsage } from "@/lib/types_ext";

export const ENTITLEMENTS_KEY = ["entitlements"] as const;

/** What the license allows, as the UI asks about it. While the entitlements
 *  are unknown (loading, refused, failed) every feature counts as available
 *  and no limit as reached: the server still decides, and a marker the UI is
 *  unsure of is not shown. */
export interface EntitlementsView {
  /** null while unknown. */
  data: Entitlements | null;
  has: (feature: Feature) => boolean;
  /** The edition that adds a feature this install lacks; null when it has it
   *  or the entitlements are unknown. */
  needs: (feature: Feature) => Edition | null;
  /** A limit that is set, with its use; null when unlimited or unknown. */
  limit: (key: LimitKey) => LimitUsage | null;
  /** The limit is set and used up: one more would be refused. */
  full: (key: LimitKey) => boolean;
}

/** Anything but the expected shape reads as unknown, never as a crash. */
function parse(value: unknown): Entitlements | null {
  if (!value || typeof value !== "object") return null;
  const e = value as Partial<Entitlements>;
  const ok =
    typeof e.edition === "string" &&
    typeof e.state === "string" &&
    Array.isArray(e.features) &&
    !!e.needs &&
    typeof e.needs === "object" &&
    !!e.limits &&
    typeof e.limits === "object";
  return ok ? (value as Entitlements) : null;
}

async function fetchEntitlements(): Promise<Entitlements | null> {
  try {
    return parse(await api.get<unknown>("/system/entitlements"));
  } catch (e) {
    // A client viewer may not read them: unknown, which hides every marker.
    if (e instanceof ApiError && e.status === 403) return null;
    throw e;
  }
}

function view(data: Entitlements | null): EntitlementsView {
  const lacks = (f: Feature) => !!data && !data.features.includes(f);
  const limit = (key: LimitKey): LimitUsage | null => {
    const u = data?.limits[key];
    return u && typeof u.max === "number" && u.max > 0 ? u : null;
  };
  return {
    data,
    has: (f) => !lacks(f),
    needs: (f) => (lacks(f) ? (data?.needs[f] ?? null) : null),
    limit,
    full: (key) => {
      const u = limit(key);
      return !!u && u.used >= u.max;
    },
  };
}

/** The license in force, cached for every component that asks. `enabled:
 *  false` keeps this caller from fetching (a hidden panel); cached data is
 *  still used. Client viewers are never asked for: the API refuses them. */
export function useEntitlements({ enabled = true }: { enabled?: boolean } = {}): EntitlementsView {
  const auth = use(AuthContext);
  const staff = auth?.user?.role !== "ClientViewer";
  const query = useQuery({
    queryKey: ENTITLEMENTS_KEY,
    queryFn: fetchEntitlements,
    enabled: enabled && staff,
    // Usage moves as people add targets and users; the edition rarely does.
    staleTime: 60_000,
  });
  const data = staff ? (query.data ?? null) : null;
  return useMemo(() => view(data), [data]);
}
