import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ScrollText, Search } from "lucide-react";
import { useState } from "react";

import { EmptyState, ErrorState, Pagination, SearchInput, TableSkeleton, Tooltip } from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime } from "@/lib/format";
import { useDebounced } from "@/lib/useDebounced";
import type { NamedAuditPage } from "@/lib/types";
import { DetailLine, SentenceView } from "./AuditSentence";
import { auditDetails, auditSentence } from "./describe";

const PAGE_SIZE = 10;

/** What happened to one target, newest first, told as sentences with names
 *  and links (the same words as the Audit log). */
export function AuditTimeline({ targetId }: { targetId: string }) {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const q = useDebounced(search.trim());
  const query = useQuery({
    queryKey: ["audit", "target", targetId, q, page],
    queryFn: () =>
      api.get<NamedAuditPage>(
        `/audit?${new URLSearchParams({
          target_id: targetId,
          limit: String(PAGE_SIZE),
          offset: String((page - 1) * PAGE_SIZE),
          ...(q ? { q } : {}),
        })}`,
      ),
    placeholderData: keepPreviousData,
  });

  const searchBox = (
    <div className="border-b border-border px-3.5 py-2">
      <div className="w-full sm:w-72">
        <SearchInput
          label="Search this target's activity"
          placeholder="Search activity"
          value={search}
          onChange={(v) => {
            setSearch(v);
            setPage(1);
          }}
        />
      </div>
    </div>
  );

  if (query.isPending) return <TableSkeleton rows={4} cols={2} />;
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />;
  }
  const { items, total } = query.data;
  if (total === 0 && !q) {
    return <EmptyState icon={ScrollText} title="No activity yet" description="Actions on this target appear here." />;
  }
  return (
    <>
      {searchBox}
      {total === 0 ? (
        <EmptyState icon={Search} title="Nothing matches" description="Try other words." className="py-8" />
      ) : (
        <ol aria-label="Activity" className={cn("divide-y divide-border", query.isPlaceholderData && "opacity-60")}>
          {items.map((e) => (
            <li key={e.id} className="flex items-start gap-3 px-3.5 py-2">
              <span className="mt-2 size-1.5 shrink-0 rounded-full bg-fg-subtle" aria-hidden />
              <div className="min-w-0 flex-1 text-sm text-fg-muted">
                <SentenceView sentence={auditSentence(e)} />
                <DetailLine text={auditDetails(e.details)} />
              </div>
              <Tooltip content={absoluteTime(e.created_at)}>
                <button type="button" className="-my-1 shrink-0 cursor-default py-1 font-mono text-xs text-fg-muted tabular-nums">
                  {stamp(e.created_at)}
                </button>
              </Tooltip>
            </li>
          ))}
        </ol>
      )}
      <Pagination
        page={page}
        pageCount={Math.max(1, Math.ceil(total / PAGE_SIZE))}
        total={total}
        pageSize={PAGE_SIZE}
        setPage={setPage}
      />
    </>
  );
}
