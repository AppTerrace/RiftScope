import { useQuery } from "@tanstack/react-query";
import { CircleCheck, ScrollText, ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Avatar,
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Input,
  Panel,
  Spinner,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tooltip,
  Tr,
} from "@/components/ui";
import { api } from "@/lib/api";
import { absoluteTime, relativeTime } from "@/lib/format";
import { auditActionLabel } from "@/lib/labels";
import type { AuditEntry, AuditVerification } from "@/lib/types";

export function AuditPage() {
  const [q, setQ] = useState("");
  const log = useQuery({ queryKey: ["audit"], queryFn: () => api.get<AuditEntry[]>("/audit?limit=200") });
  const verify = useQuery({
    queryKey: ["audit-verify"],
    queryFn: () => api.get<AuditVerification>("/audit/verify"),
  });

  const rows = (log.data ?? []).filter((e) => {
    if (!q) return true;
    const hay = `${e.action} ${e.actor_email} ${e.entity_type} ${JSON.stringify(e.details)}`.toLowerCase();
    return hay.includes(q.toLowerCase());
  });

  return (
    <div>
      <PageHeader
        eyebrow="Govern"
        title="Audit log"
        description="Append-only, hash-chained record of every privileged action. Rows cannot be edited or deleted."
        actions={<ChainStatus verify={verify.data} pending={verify.isPending} onRecheck={() => verify.refetch()} />}
      />
      <PageBody className="space-y-3">
        <div className="w-full sm:w-72">
          <Input
            type="search"
            aria-label="Search the audit log"
            placeholder="Filter by action, actor, entity…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
        <Panel className="overflow-hidden">
          {log.isPending ? (
            <TableSkeleton rows={6} cols={4} />
          ) : log.isError ? (
            <ErrorState message={(log.error as Error).message} onRetry={() => void log.refetch()} />
          ) : rows.length > 0 ? (
            <Table className="@max-2xl:[&_tr>*:nth-child(4)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden @max-lg:[&_tr>*:nth-child(1)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <Th className="w-16">#</Th>
                  <Th>Action</Th>
                  <Th>Actor</Th>
                  <Th>Entity</Th>
                  <Th className="text-right">When</Th>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((e) => (
                  <Tr key={e.id}>
                    <Td className="font-mono text-2xs text-fg-subtle tabular-nums">{e.id}</Td>
                    <Td>
                      <div className="font-medium text-fg">{auditActionLabel(e.action)}</div>
                      {hasDetail(e.details) && (
                        <code className="font-mono text-2xs text-fg-subtle">{summarize(e.details)}</code>
                      )}
                    </Td>
                    <Td>
                      {e.actor_email ? (
                        <span className="flex items-center gap-2">
                          <Avatar name={e.actor_email} size="sm" />
                          <span className="text-fg-muted">{e.actor_email}</span>
                        </span>
                      ) : (
                        <span className="text-fg-subtle">system</span>
                      )}
                    </Td>
                    <Td>
                      <Badge tone="outline" mono>
                        {e.entity_type}
                      </Badge>
                    </Td>
                    <Td className="text-right">
                      <Tooltip content={`${absoluteTime(e.created_at)} · hash ${e.hash.slice(0, 12)}…`}>
                        <button type="button" className="cursor-default font-mono text-xs text-fg-muted tabular-nums">
                          {relativeTime(e.created_at)}
                        </button>
                      </Tooltip>
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          ) : log.data && log.data.length > 0 ? (
            <EmptyState title="No matching entries" description="Try a different search." />
          ) : (
            <EmptyState
              icon={ScrollText}
              title="No audit entries yet"
              description="Privileged actions are recorded here as they happen."
            />
          )}
        </Panel>
      </PageBody>
    </div>
  );
}

function ChainStatus({
  verify,
  pending,
  onRecheck,
}: {
  verify: AuditVerification | undefined;
  pending: boolean;
  onRecheck: () => void;
}) {
  if (pending || !verify) {
    return (
      <span className="flex items-center gap-2 text-xs text-fg-muted">
        <Spinner /> Verifying chain
      </span>
    );
  }
  return (
    <div className="flex items-center gap-2">
      {verify.ok ? (
        <Badge tone="accent">
          <ShieldCheck /> Chain intact
        </Badge>
      ) : (
        <Badge tone="danger">
          <ShieldAlert /> Broken at #{verify.first_bad_id}
        </Badge>
      )}
      <span className="font-mono text-2xs text-fg-subtle tabular-nums">{verify.entries} entries</span>
      <Button size="sm" variant="secondary" onClick={onRecheck}>
        <CircleCheck /> Re-verify
      </Button>
    </div>
  );
}

function hasDetail(d: Record<string, unknown>): boolean {
  return Object.keys(d).length > 0;
}

function summarize(d: Record<string, unknown>): string {
  return Object.entries(d)
    .slice(0, 3)
    .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("/") : String(v)}`)
    .join("  ");
}
