import { ChevronLeft, ChevronRight } from "lucide-react";

import { cn } from "@/lib/cn";
import { Button } from "./Button";

/** "11–20 of 37" with previous/next. Renders nothing when everything fits on one page. */
export function Pagination({
  page,
  pageCount,
  total,
  pageSize,
  setPage,
  className,
}: {
  page: number;
  pageCount: number;
  total: number;
  pageSize: number;
  setPage: (page: number) => void;
  className?: string;
}) {
  if (pageCount <= 1) return null;
  const from = (page - 1) * pageSize + 1;
  const to = Math.min(page * pageSize, total);
  return (
    <nav
      aria-label="Pagination"
      className={cn("flex items-center justify-between gap-3 border-t border-border px-4 py-2", className)}
    >
      <span className="font-mono text-xs text-fg-muted tabular-nums">
        {from}–{to} of {total}
      </span>
      <div className="flex items-center gap-1.5">
        <span className="mr-1 text-xs text-fg-subtle tabular-nums">
          Page {page} of {pageCount}
        </span>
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
      </div>
    </nav>
  );
}
