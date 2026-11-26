import { useState } from "react";

/** Client-side paging over an already-loaded list. The page clamps when the
 *  list shrinks (a filter, a refetch), so it never lands past the end. */
export function usePagination<T>(items: readonly T[], pageSize: number) {
  const [requested, setPage] = useState(1);
  const pageCount = Math.max(1, Math.ceil(items.length / pageSize));
  const page = Math.min(requested, pageCount);
  return {
    page,
    pageCount,
    setPage,
    pageItems: items.slice((page - 1) * pageSize, page * pageSize),
    total: items.length,
    pageSize,
  };
}

/** A rows-per-page choice, remembered in this browser under `storageKey` so a
 *  list opens at the size last picked. A stored value that is not on offer
 *  (an old choice, a hand edit) falls back to `fallback`. */
export function useStoredPageSize(storageKey: string, sizes: readonly number[], fallback: number) {
  const [size, setSize] = useState(() => {
    try {
      const n = Number(localStorage.getItem(storageKey));
      return sizes.includes(n) ? n : fallback;
    } catch {
      return fallback;
    }
  });
  const choose = (n: number) => {
    setSize(n);
    try {
      localStorage.setItem(storageKey, String(n));
    } catch {
      // Storage unavailable (private mode): the choice lasts for this visit.
    }
  };
  return [size, choose] as const;
}

/** The page numbers a pager offers: all of them when there are few, else
 *  the first, the last and the ones around the current page, with a gap
 *  where pages are left out: 1 … 4 5 6 … 12. */
export function pageNumbers(page: number, pageCount: number): (number | "gap")[] {
  if (pageCount <= 7) return Array.from({ length: pageCount }, (_, i) => i + 1);
  const shown = new Set([1, pageCount, page - 1, page, page + 1]);
  // Near either end, keep five in a row rather than a gap of one page.
  if (page <= 4) [2, 3, 4, 5].forEach((n) => shown.add(n));
  if (page >= pageCount - 3) [pageCount - 4, pageCount - 3, pageCount - 2, pageCount - 1].forEach((n) => shown.add(n));
  const pages = [...shown].filter((n) => n >= 1 && n <= pageCount).sort((a, b) => a - b);
  return pages.flatMap((n, i) => (i > 0 && n - pages[i - 1]! > 1 ? ["gap" as const, n] : [n]));
}
