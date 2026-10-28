import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ScrollText } from "lucide-react";
import { useState } from "react";

import { EmptyState, ErrorState, Pagination, TableSkeleton, Tooltip } from "@/components/ui";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime, relativeTime } from "@/lib/format";
import { auditActionLabel, summarizeAuditDetails } from "@/lib/labels";
import type { AuditPage } from "@/lib/types";

const PAGE_SIZE = 10;

/** A compact, paged audit trail for one target, newest first. */
export function AuditTimeline({ targetId }: { targetId: string }) {
  const [page, setPage] = useState(1);
  const query = useQuery({
    queryKey: ["audit", "target", targetId, page],
    queryFn: () =>
      api.get<AuditPage>(`/audit?target_id=${targetId}&limit=${PAGE_SIZE}&offset=${(page - 1) * PAGE_SIZE}`),
    placeholderData: keepPreviousData,
  });

  if (query.isPending) return <TableSkeleton rows={4} cols={2} />;
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />;
  }
  const { items, total } = query.data;
  if (total === 0) {
    return <EmptyState icon={ScrollText} title="No activity yet" description="Actions on this target appear here." />;
  }
  return (
    <>
      <ol className={cn("divide-y divide-border", query.isPlaceholderData && "opacity-60")}>
        {items.map((e) => (
          <li key={e.id} className="flex items-start gap-3 px-3.5 py-2">
            <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-fg-subtle" aria-hidden />
            <div className="min-w-0 flex-1">
              <div className="text-sm text-fg">{auditActionLabel(e.action)}</div>
              <div className="truncate text-xs text-fg-subtle">
                {e.actor_email || "system"}
                {Object.keys(e.details).length > 0 && (
                  <code className="ml-2 font-mono text-2xs">{summarizeAuditDetails(e.details)}</code>
                )}
              </div>
            </div>
            <Tooltip content={absoluteTime(e.created_at)}>
              <button type="button" className="shrink-0 cursor-default font-mono text-xs text-fg-muted tabular-nums">
                {relativeTime(e.created_at)}
              </button>
            </Tooltip>
          </li>
        ))}
      </ol>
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
