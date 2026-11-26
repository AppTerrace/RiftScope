import { api, type Page } from "@/lib/api";
import type { ScanRow } from "@/lib/types";

/** Rows per request to GET /scans (the API's default page). */
export const SCAN_PAGE_SIZE = 200;

/** What a list of runs holds: the scans that stand alone, or the rounds of pentests. */
export type ScanKind = "scan" | "pentest";

/** The newest `pages` pages of the scans list as one list, plus how many scans
 *  the server has in all. Pages are fetched in order; a scan that moved between
 *  two requests (a new one arrived meanwhile) is kept once. `kind` keeps the
 *  scans that stand alone or the rounds of pentests, each with its own total. */
export async function loadScanPages(
  pages: number,
  pageSize = SCAN_PAGE_SIZE,
  kind?: ScanKind,
): Promise<Page<ScanRow>> {
  const items: ScanRow[] = [];
  const seen = new Set<string>();
  let total = 0;
  // A server that does not know the filter sends both kinds, and counts both.
  let unfiltered = false;
  for (let i = 0; i < pages; i++) {
    const page = await api.getPage<ScanRow>(
      `/scans?limit=${pageSize}&offset=${i * pageSize}${kind ? `&kind=${kind}` : ""}`,
    );
    total = page.total;
    for (const s of page.items) {
      if (kind && (kind === "pentest") !== !!s.pentest_id) {
        unfiltered = true;
        continue;
      }
      if (!seen.has(s.id)) {
        seen.add(s.id);
        items.push(s);
      }
    }
    if (page.items.length < pageSize) break; // the last page
  }
  // Its total then counts the other kind too: only what was kept is known.
  return { items, total: unfiltered ? items.length : Math.max(total, items.length) };
}
