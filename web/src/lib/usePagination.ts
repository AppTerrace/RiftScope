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
