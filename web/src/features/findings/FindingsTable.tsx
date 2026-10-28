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
import { CONFIDENCE, FINDING_STATUS, PRIORITY } from "@/lib/labels";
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
      <Table
        framed={false}
        className={
          showHost
            ? "@max-4xl:[&_tr>*:nth-child(7)]:hidden @max-3xl:[&_tr>*:nth-child(4)]:hidden @max-2xl:[&_tr>*:nth-child(1)]:hidden @max-xl:[&_tr>*:nth-child(5)]:hidden @max-lg:[&_tr>*:nth-child(6)]:hidden"
            : "@max-3xl:[&_tr>*:nth-child(6)]:hidden @max-2xl:[&_tr>*:nth-child(1)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(5)]:hidden"
        }
      >
        <Thead>
          <Tr>
            <Th className="w-14">Prio</Th>
            <Th className="w-24">Severity</Th>
            <Th>Finding</Th>
            {showHost && <Th>Target</Th>}
            <Th>CVSS 4.0</Th>
            <Th>Status</Th>
            <Th className="text-right">Seen</Th>
          </Tr>
        </Thead>
        <Tbody>
          {rows.map((f) => (
            <Tr key={f.id} className="cursor-pointer" onClick={() => setOpenId(f.id)}>
              <Td>
                {f.priority ? (
                  <Badge tone={PRIORITY[f.priority].tone === "danger" ? "danger" : "outline"} mono>
                    {PRIORITY[f.priority].label}
                  </Badge>
                ) : (
                  <span className="text-fg-subtle">—</span>
                )}
              </Td>
              <Td>
                <SeverityBadge severity={f.severity} />
              </Td>
              <Td>
                <div className="flex items-center gap-1.5">
                  <span className="font-medium text-fg">{f.title}</span>
                  {f.is_manual && <Badge tone="outline" mono>manual</Badge>}
                </div>
                <div className="flex flex-wrap items-center gap-x-1.5 text-xs text-fg-subtle">
                  <span className="font-mono whitespace-nowrap">{f.cwe}</span>
                  {f.cve && <span className="font-mono whitespace-nowrap">· {f.cve}</span>}
                  {f.endpoint && (
                    <span className="min-w-0 font-mono [overflow-wrap:anywhere]">
                      · {f.endpoint}
                      {f.param && f.param !== f.cve && `?${f.param}`}
                    </span>
                  )}
                  <span>· {CONFIDENCE[f.confidence]} confidence</span>
                </div>
              </Td>
              {showHost && <Td className="font-mono text-xs text-fg-muted">{f.target_hostname}</Td>}
              <Td className="font-mono text-xs tabular-nums text-fg">
                <span className="inline-flex items-center gap-1">
                  {f.cvss4_score > 0 ? f.cvss4_score.toFixed(1) : "—"}
                  <span
                    aria-hidden
                    title={f.severity_confirmed ? "Human-confirmed" : "Engine proposed"}
                    className={`size-1.5 rounded-full ${f.severity_confirmed ? "bg-accent-line" : "border border-fg-subtle"}`}
                  />
                </span>
              </Td>
              <Td>
                <Badge tone={FINDING_STATUS[f.status].tone === "accent" ? "accent" : FINDING_STATUS[f.status].tone === "danger" ? "danger" : "outline"} mono>
                  {FINDING_STATUS[f.status].label}
                </Badge>
              </Td>
              <Td className="text-right font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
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
