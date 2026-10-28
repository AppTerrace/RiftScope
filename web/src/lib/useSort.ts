import { useMemo, useState } from "react";

export type SortDir = "asc" | "desc";
export interface SortState<K extends string> {
  key: K;
  dir: SortDir;
}

type SortValue = string | number | null | undefined;

/** Client-side sorting over an already-loaded list. Each column names an
 *  accessor; empty values always sort last. A new column starts descending for
 *  numbers and dates (biggest / newest first) and ascending for text. The sort
 *  is stable, so ties keep the server's order. */
export function useSort<T, K extends string>(
  items: readonly T[],
  accessors: Record<K, (item: T) => SortValue>,
  initial: SortState<NoInfer<K>>,
) {
  const [sort, setSort] = useState<SortState<K>>(initial);

  const sorted = useMemo(() => {
    const get = accessors[sort.key];
    const sign = sort.dir === "asc" ? 1 : -1;
    return [...items].sort((a, b) => {
      const x = get(a);
      const y = get(b);
      const xEmpty = x === null || x === undefined || x === "";
      const yEmpty = y === null || y === undefined || y === "";
      if (xEmpty || yEmpty) return xEmpty === yEmpty ? 0 : xEmpty ? 1 : -1;
      if (typeof x === "number" && typeof y === "number") return (x - y) * sign;
      return String(x).localeCompare(String(y), undefined, { numeric: true }) * sign;
    });
    // accessors is a static map per call site.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items, sort]);

  const toggle = (key: K) =>
    setSort((s) => {
      if (s.key === key) return { key, dir: s.dir === "asc" ? "desc" : "asc" };
      const sample = items.map(accessors[key]).find((v) => v !== null && v !== undefined);
      return { key, dir: typeof sample === "number" ? "desc" : "asc" };
    });

  return { sort, toggle, sorted };
}
