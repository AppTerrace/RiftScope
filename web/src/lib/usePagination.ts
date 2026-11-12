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
