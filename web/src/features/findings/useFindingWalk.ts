/* Walking the list a finding was opened from, on the finding's page: where it
   is in it, the one before and the one after. Only the three rows around it
   are asked for, wherever it is in a list of thousands. */
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import { useSearchParams } from "react-router-dom";

import { api } from "@/lib/api";
import type { FindingRow } from "@/lib/types";
import { filterParams, readQueue, sortParams, viewLabel, walkPath } from "./queue";
import { findingQuery, useClientView } from "./useFindingActions";

export interface Walk {
  /** The list's name: "To triage". */
  view: string;
  /** Where the finding is in it, from 1; null once it has left it (a
   *  decision took it out of the view). */
  position: number | null;
  total: number;
  /** The pages of the findings before and after it, in the same list. */
  prev: string | null;
  next: string | null;
  /** The list itself, as it was filtered. */
  list: string;
  /** The three rows are still those of the finding walked from. */
  settling: boolean;
}

/** The list this finding's page was opened from, as its address says
 *  (`?from=…&at=…`), or null when it was not opened from one. */
export function useFindingWalk(findingId: string): Walk | null {
  const qc = useQueryClient();
  const client = useClientView();
  const [params] = useSearchParams();
  const from = params.get("from");
  const at = Number(params.get("at") ?? "");
  const valid = from !== null && params.has("at") && Number.isInteger(at) && at >= 0;
  const queue = useMemo(() => (valid ? readQueue(new URLSearchParams(from ?? "")) : null), [from, valid]);
  const offset = Math.max(0, at - 1);

  const query = useQuery({
    queryKey: ["findings", "walk", from, offset],
    queryFn: () => {
      const p = sortParams(filterParams(queue!.filters), queue!.sort);
      p.set("limit", "3");
      p.set("offset", String(offset));
      return api.getPage<FindingRow>(`/findings?${p}`);
    },
    enabled: !!queue,
    // The pager stays put while the next finding's neighbours load.
    placeholderData: keepPreviousData,
  });

  const walk = useMemo((): Walk | null => {
    if (!queue || !from || !query.data) return null;
    const rows = query.data.items;
    const settling = query.isPlaceholderData;
    const k = settling ? -1 : rows.findIndex((r) => r.id === findingId);
    // Still in the list: its neighbours are beside it. Gone from it (Confirm
    // took it out of To triage): what now stands in its place comes next.
    const index = k >= 0 ? offset + k : null;
    const prevAt = (index ?? at) - 1;
    const nextAt = index === null ? at : index + 1;
    const rowAt = (i: number) => (settling || i < 0 ? null : (rows[i - offset] ?? null));
    const prev = rowAt(prevAt);
    const next = rowAt(nextAt);
    return {
      view: viewLabel(queue.filters.view, { client }),
      position: index === null ? null : index + 1,
      total: query.data.total,
      prev: prev && prev.id !== findingId ? walkPath(prev.id, from, prevAt) : null,
      next: next && next.id !== findingId ? walkPath(next.id, from, nextAt) : null,
      list: `/findings?${from}`,
      settling,
    };
  }, [queue, from, query.data, query.isPlaceholderData, findingId, offset, at, client]);

  // The next finding is on its way before it is asked for.
  const nextId = walk?.next ? new URL(walk.next, "http://x").pathname.split("/").pop() : undefined;
  useEffect(() => {
    if (nextId) void qc.prefetchQuery(findingQuery(nextId));
  }, [qc, nextId]);

  return walk;
}
