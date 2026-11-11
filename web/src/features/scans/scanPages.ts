import { api, type Page } from "@/lib/api";
import type { ScanRow } from "@/lib/types";

/** Rows per request to GET /scans (the API's default page). */
export const SCAN_PAGE_SIZE = 200;

/** The newest `pages` pages of the scans list as one list, plus how many scans
 *  the server has in all. Pages are fetched in order; a scan that moved between
 *  two requests (a new one arrived meanwhile) is kept once. */
export async function loadScanPages(pages: number, pageSize = SCAN_PAGE_SIZE): Promise<Page<ScanRow>> {
  const items: ScanRow[] = [];
  const seen = new Set<string>();
  let total = 0;
  for (let i = 0; i < pages; i++) {
    const page = await api.getPage<ScanRow>(`/scans?limit=${pageSize}&offset=${i * pageSize}`);
    total = page.total;
    for (const s of page.items) {
      if (!seen.has(s.id)) {
        seen.add(s.id);
        items.push(s);
      }
    }
    if (page.items.length < pageSize) break; // the last page
  }
  return { items, total: Math.max(total, items.length) };
}
