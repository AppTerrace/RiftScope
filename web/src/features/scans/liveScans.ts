/* The runs under way, or about to be, in one short list read often: what the
   Scans page's Running now panel and the targets tables show live. */
import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { SCAN_STATUS } from "@/lib/labels";
import type { ScanProgress, ScanRow, ScanStatus } from "@/lib/types";
import type { ScanStage } from "@/lib/types_scans";
import { IN_FLIGHT } from "./queue";
import { countStages } from "./stages";

/** Running, waiting for a slot or starting, and plans that wait for a decision. */
export const LIVE_STATUSES: readonly ScanStatus[] = ["running", "queued", "approved", "awaiting_approval"];

export const LIVE_SCANS_KEY = ["scans", "live"] as const;

/** Every run under way across the projects the reader can see, and every
 *  plan waiting for a decision. Quick while something runs or waits in
 *  line; now and then while plans only wait for a person. */
export function useLiveScans(enabled = true) {
  return useQuery({
    queryKey: LIVE_SCANS_KEY,
    queryFn: async () => {
      const rows = await api.get<ScanRow[]>(`/scans?${LIVE_STATUSES.map((s) => `status=${s}`).join("&")}&limit=200`);
      // Kept to them here too: a server that does not know the filter sends everything.
      return rows.filter((s) => LIVE_STATUSES.includes(s.status));
    },
    enabled,
    refetchInterval: (q) => ((q.state.data ?? []).some((s) => IN_FLIGHT.has(s.status)) ? 1500 : 10_000),
  });
}

/** Each target's run under way: the one at work, else the one in line, else
 *  the plan waiting for a decision. */
export function liveByTarget(rows: readonly ScanRow[] | undefined): Map<string, ScanRow> {
  const rank = (s: ScanRow) => (s.status === "running" ? 0 : IN_FLIGHT.has(s.status) ? 1 : 2);
  const out = new Map<string, ScanRow>();
  for (const s of rows ?? []) {
    const had = out.get(s.target_id);
    if (!had || rank(s) < rank(had)) out.set(s.target_id, s);
  }
  return out;
}

/** What a run's chip says: its status, and where it stands when that is
 *  known ("Running · 24/30", "Queued · #2"). */
export function runWords(scan: {
  status: ScanStatus;
  queue_position?: number | null;
  progress?: ScanProgress | null;
}): string {
  switch (scan.status) {
    case "running": {
      const p = scan.progress;
      return p?.step && p.steps ? `Running · ${p.step}/${p.steps}` : "Running";
    }
    case "queued":
    case "approved":
      return scan.queue_position ? `Queued · #${scan.queue_position}` : "Queued";
    default:
      return SCAN_STATUS[scan.status].label;
  }
}

/** How far a run at work has come, as a share: its stages that have ended,
 *  of all of them. Null where it does not say. */
export function runShare(progress: ScanProgress | null | undefined): number | null {
  const stages: readonly ScanStage[] = progress?.stages ?? [];
  if (stages.length > 0) return countStages(stages).ended / stages.length;
  if (progress?.step && progress.steps) return (progress.step - 1) / progress.steps;
  return null;
}
