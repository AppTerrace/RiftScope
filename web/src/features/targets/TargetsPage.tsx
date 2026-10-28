import { useQuery } from "@tanstack/react-query";
import { Crosshair, ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  EmptyState,
  ErrorState,
  Panel,
  Segmented,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tooltip,
  Tr,
} from "@/components/ui";
import { targetPath } from "@/lib/nav";
import { api } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { TARGET_TYPE, VERIFICATION_STATUS } from "@/lib/labels";
import type { TargetRow } from "@/lib/types_ext";

type Filter = "all" | "actionable" | "unverified";

export function TargetsPage() {
  const [filter, setFilter] = useState<Filter>("all");
  const query = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets") });

  const counts = useMemo(() => {
    const data = query.data ?? [];
    return {
      all: data.length,
      actionable: data.filter((t) => t.actionable).length,
      unverified: data.filter((t) => t.verification_status !== "verified").length,
    };
  }, [query.data]);

  const rows = (query.data ?? []).filter((t) =>
    filter === "all" ? true : filter === "actionable" ? t.actionable : t.verification_status !== "verified",
  );

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Targets"
        description="Every asset across your projects, with its live authorization-gate decision."
      />
      <PageBody className="space-y-3">
        <Segmented<Filter>
          label="Filter targets"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All", count: counts.all },
            { value: "actionable", label: "Actionable", count: counts.actionable },
            { value: "unverified", label: "Unverified", count: counts.unverified },
          ]}
        />
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={4} cols={5} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length > 0 ? (
            <Table className="@max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(3)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <Th>Target</Th>
                  <Th>Project</Th>
                  <Th>Verification</Th>
                  <Th>Status</Th>
                  <Th className="text-right">Gate</Th>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((t) => {
                  const vs = VERIFICATION_STATUS[t.verification_status];
                  return (
                    <Tr key={t.id}>
                      <Td>
                        <Link
                          to={targetPath(t.project_id, t.id)}
                          className="font-mono text-xs text-fg hover:underline"
                        >
                          {t.hostname}
                        </Link>
                        <div className="text-xs text-fg-subtle">{TARGET_TYPE[t.type]}</div>
                      </Td>
                      <Td>
                        <Link to={`/projects/${t.project_id}`} className="text-fg-muted hover:text-fg">
                          {t.project_name}
                        </Link>
                      </Td>
                      <Td>
                        <StatusDot tone={vs.tone} label={vs.label} />
                      </Td>
                      <Td>
                        <Badge tone={t.status === "ready" ? "accent" : "outline"} mono>
                          {t.status}
                        </Badge>
                      </Td>
                      <Td className="text-right">
                        {t.actionable ? (
                          <Badge tone="accent">
                            <ShieldCheck /> actionable
                          </Badge>
                        ) : (
                          <Tooltip content={t.gate_reasons.join(" · ") || "Locked"}>
                            <button type="button" className="cursor-default">
                              <Badge tone="outline">locked</Badge>
                            </button>
                          </Tooltip>
                        )}
                      </Td>
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
          ) : query.data && query.data.length > 0 ? (
            <EmptyState title="No targets match" description="Try a different filter." />
          ) : (
            <EmptyState
              icon={Crosshair}
              title="No targets yet"
              description="Targets are registered inside a project."
            />
          )}
        </Panel>
        <p className="font-mono text-2xs text-fg-subtle">
          {query.data ? `${rows.length} of ${counts.all} targets` : ""}
          {query.data && query.data.length > 0 ? ` · updated ${relativeTime(new Date().toISOString())}` : ""}
        </p>
      </PageBody>
    </div>
  );
}
