import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from "lucide-react";

import { cn } from "@/lib/cn";
import { Button } from "./Button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./Select";

/** "11–20 of 37" with previous/next. Renders nothing when everything fits on one
 *  page, unless it also offers a rows-per-page choice (`pageSizeOptions` +
 *  `onPageSizeChange`), which stays visible so the size can be changed back. */
export function Pagination({
  page,
  pageCount,
  total,
  pageSize,
  setPage,
  pageSizeOptions,
  onPageSizeChange,
  className,
}: {
  page: number;
  pageCount: number;
  total: number;
  pageSize: number;
  setPage: (page: number) => void;
  pageSizeOptions?: readonly number[];
  onPageSizeChange?: (size: number) => void;
  className?: string;
}) {
  const sizable = !!pageSizeOptions?.length && !!onPageSizeChange;
  if (total === 0 || (pageCount <= 1 && !sizable)) return null;
  const from = (page - 1) * pageSize + 1;
  const to = Math.min(page * pageSize, total);
  return (
    <nav
      aria-label="Pagination"
      className={cn("flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2", className)}
    >
      <div className="flex items-center gap-4">
        <span className="font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
          {from.toLocaleString()}–{to.toLocaleString()} of {total.toLocaleString()}
        </span>
        {sizable && (
          <span className="flex items-center gap-2 text-xs whitespace-nowrap text-fg-subtle">
            Rows per page
            <span className="w-[4.5rem]">
              <Select value={String(pageSize)} onValueChange={(v) => onPageSizeChange(Number(v))}>
                <SelectTrigger aria-label="Rows per page" className="font-mono text-xs tabular-nums">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {pageSizeOptions.map((n) => (
                    <SelectItem key={n} value={String(n)} className="font-mono text-xs tabular-nums">
                      {n}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </span>
          </span>
        )}
      </div>
      {pageCount > 1 && (
        <div className="flex items-center gap-1.5">
          <span className="mr-1 text-xs text-fg-subtle tabular-nums">
            Page {page.toLocaleString()} of {pageCount.toLocaleString()}
          </span>
          {pageCount > 2 && (
            <Button size="icon-sm" aria-label="First page" disabled={page <= 1} onClick={() => setPage(1)}>
              <ChevronsLeft />
            </Button>
          )}
          <Button size="icon-sm" aria-label="Previous page" disabled={page <= 1} onClick={() => setPage(page - 1)}>
            <ChevronLeft />
          </Button>
          <Button
            size="icon-sm"
            aria-label="Next page"
            disabled={page >= pageCount}
            onClick={() => setPage(page + 1)}
          >
            <ChevronRight />
          </Button>
          {pageCount > 2 && (
            <Button
              size="icon-sm"
              aria-label="Last page"
              disabled={page >= pageCount}
              onClick={() => setPage(pageCount)}
            >
              <ChevronsRight />
            </Button>
          )}
        </div>
      )}
    </nav>
  );
}
