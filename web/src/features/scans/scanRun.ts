/* Reading a scan: kept fresh while it runs, its request log followed, its
   findings, and the words for how a run ended. Shared by the scan's page and
   the review dialog. */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";

import { api } from "@/lib/api";
import type { FindingRow, Scan, ScanRequest } from "@/lib/types";
import type { ScanSummary } from "@/lib/types_scans";
import { isInFlight } from "./queue";

/** A scan kept fresh from its id — followed while it waits in the queue or
 *  runs, so its page turns live when it starts. `initial` is what a list row
 *  already says of it. */
export function useLiveScan<T extends Scan = Scan>(scanId: string | undefined, initial?: T | null, enabled = true) {
  return useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.get<T>(`/scans/${scanId}`),
    enabled: enabled && !!scanId,
    initialData: initial ?? undefined,
    refetchInterval: (q) => (isInFlight(q.state.data as Scan | undefined) ? 1200 : false),
  });
}

/** Approved or running: what the run is doing is followed live. */
export const isLive = (scan: Pick<Scan, "status"> | null | undefined) =>
  ["approved", "running"].includes(scan?.status ?? "");

/** A run that was halted, stopped or interrupted keeps what it found before that. */
export const hasRun = (scan: Pick<Scan, "status" | "engines">) =>
  scan.status === "completed" ||
  (["killed", "cancelled", "failed"].includes(scan.status) && Object.keys(scan.engines ?? {}).length > 0);

/** Ended before its plan did: failed, halted by the kill switch, or stopped. */
export const endedEarly = (scan: Pick<Scan, "status">) => ["failed", "killed", "cancelled"].includes(scan.status);

// The server's largest page of the request log (api/app/routers/scans.py).
const LOG_PAGE = 2000;

/** The request log as far as it has been read: `more` while the last read
 *  came back full, so there is more on the server already. */
export interface RequestLogData {
  rows: ScanRequest[];
  more: boolean;
}

/** Every request the scan sent, followed rather than re-read: each read asks
 *  for what came after the last request it holds and adds it to them. One
 *  last read once the run finishes, so the log matches the final counts. */
export function useRequestLog(scan: Scan | null | undefined, enabled = true) {
  const qc = useQueryClient();
  const running = isLive(scan);
  const requests = useQuery({
    queryKey: ["scan-requests", scan?.id],
    queryFn: async ({ queryKey }): Promise<RequestLogData> => {
      const seen = qc.getQueryData<RequestLogData>(queryKey)?.rows ?? [];
      const after = seen.at(-1)?.seq ?? 0;
      const page = await api.get<ScanRequest[]>(`/scans/${scan!.id}/requests?after=${after}&limit=${LOG_PAGE}`);
      const fresh = page.filter((r) => r.seq > after);
      return { rows: fresh.length > 0 ? [...seen, ...fresh] : seen, more: page.length >= LOG_PAGE };
    },
    enabled: enabled && !!scan && !["awaiting_approval", "blocked", "rejected", "queued"].includes(scan.status),
    // A full page means more is waiting: read on at once. Otherwise look again
    // every second while the scan runs, and not at all once it has ended.
    refetchInterval: (q) => (q.state.data?.more ? 100 : running ? 1000 : false),
  });
  useEffect(() => {
    if (!running) void requests.refetch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);
  return requests;
}

export type FindingFilter = "all" | "new" | "reopened";

/** The findings this run produced or re-observed (that run's report). */
export function useScanFindings(scan: Scan, enabled = true) {
  return useQuery({
    queryKey: ["scan-findings", scan.id, scan.findings_total],
    queryFn: () => api.get<FindingRow[]>(`/scans/${scan.id}/findings`),
    enabled,
  });
}

/** Which of a run's findings it reported first, and which it saw again after
 *  they were closed as fixed. */
export function findingMarks(scan: Scan, summary: ScanSummary | null | undefined) {
  const reopened = new Set((summary?.reopened ?? []).map((f) => f.id));
  const isNew = (f: FindingRow) =>
    f.found_by ? f.found_by.scan_id === scan.id : (summary?.new ?? []).some((n) => n.id === f.id);
  return { isNew, isReopened: (f: FindingRow) => reopened.has(f.id) };
}


/** A row's click handler that opens what the row is about — but not for a
 *  click that only bubbled to it through React from a dialog the row opened
 *  (a dialog is drawn outside the row). */
export function rowClick(open: () => void) {
  return (e: { currentTarget: Element; target: EventTarget | null }) => {
    if (e.currentTarget.contains(e.target as Node)) open();
  };
}
