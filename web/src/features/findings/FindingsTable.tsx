import { useState } from "react";

import {
  Badge,
  EmptyState,
  ErrorState,
  SeverityBadge,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { relativeTime } from "@/lib/format";
import { CONFIDENCE, FINDING_STATUS } from "@/lib/labels";
import type { FindingRow } from "@/lib/types";
import { FindingDetailDialog } from "./FindingDetailDialog";

export function FindingsTable({
  rows,
  isPending,
  isError,
  error,
  onRetry,
  showHost = true,
  emptyTitle = "No findings",
  emptyDescription = "Run a scan on a verified, ready target to surface findings.",
}: {
  rows: FindingRow[] | undefined;
  isPending: boolean;
  isError: boolean;
  error?: unknown;
  onRetry?: () => void;
  showHost?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
}) {
  const [openId, setOpenId] = useState<string | null>(null);

  if (isPending) return <TableSkeleton rows={5} cols={showHost ? 5 : 4} />;
  if (isError) return <ErrorState message={(error as Error)?.message} onRetry={onRetry} />;
  if (!rows || rows.length === 0)
    return <EmptyState title={emptyTitle} description={emptyDescription} />;

  return (
    <>
      <Table framed={false}>
        <Thead>
          <Tr>
            <Th className="w-24">Severity</Th>
            <Th>Finding</Th>
            {showHost && <Th>Target</Th>}
            <Th>CVSS</Th>
            <Th>Status</Th>
            <Th className="text-right">Seen</Th>
          </Tr>
        </Thead>
        <Tbody>
          {rows.map((f) => (
            <Tr key={f.id} className="cursor-pointer" onClick={() => setOpenId(f.id)}>
              <Td>
                <SeverityBadge severity={f.severity} />
              </Td>
              <Td>
                <div className="font-medium text-fg">{f.title}</div>
                <div className="flex items-center gap-1.5 text-xs text-fg-subtle">
                  <span className="font-mono">{f.cwe}</span>
                  {f.endpoint && <span className="font-mono">· {f.endpoint}{f.param && `?${f.param}`}</span>}
                  <span>· {CONFIDENCE[f.confidence]} confidence</span>
                </div>
              </Td>
              {showHost && <Td className="font-mono text-xs text-fg-muted">{f.target_hostname}</Td>}
              <Td className="font-mono text-xs tabular-nums text-fg">
                {f.cvss_score > 0 ? f.cvss_score.toFixed(1) : "—"}
              </Td>
              <Td>
                <Badge tone={FINDING_STATUS[f.status].tone === "accent" ? "accent" : "outline"} mono>
                  {FINDING_STATUS[f.status].label}
                </Badge>
              </Td>
              <Td className="text-right font-mono text-xs text-fg-muted tabular-nums">
                {relativeTime(f.last_seen_at)}
              </Td>
            </Tr>
          ))}
        </Tbody>
      </Table>
      <FindingDetailDialog findingId={openId} open={!!openId} onOpenChange={(o) => !o && setOpenId(null)} />
    </>
  );
}
