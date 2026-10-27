import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Panel,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { api } from "@/lib/api";
import { FINDING_STATUS, PRIORITY, SEVERITY_ORDER } from "@/lib/labels";
import type { FindingRow, FindingStatus, Priority, Severity } from "@/lib/types";
import { FindingsTable } from "./FindingsTable";
import { ManualFindingDialog } from "./ManualFindingDialog";

type SevFilter = Severity | "all";

const STATUS_FILTERS: FindingStatus[] = [
  "open", "confirmed", "assigned", "in_progress", "fix_claimed",
  "retest", "reopened", "closed", "risk_accepted", "false_positive",
];

export function FindingsPage() {
  const [sev, setSev] = useState<SevFilter>("all");
  const [status, setStatus] = useState<FindingStatus | "all">("all");
  const [priority, setPriority] = useState<Priority | "all">("all");
  const query = useQuery({ queryKey: ["findings"], queryFn: () => api.get<FindingRow[]>("/findings") });

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: query.data?.length ?? 0 };
    for (const f of query.data ?? []) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  }, [query.data]);

  const rows = (query.data ?? []).filter(
    (f) =>
      (sev === "all" || f.severity === sev) &&
      (status === "all" || f.status === status) &&
      (priority === "all" || f.priority === priority),
  );

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Findings & remediation"
        description="Triage, rate and drive findings to closed. Severity is CVSS 4.0 — the engine proposes a vector, a human confirms it. The AI never produces findings."
        actions={<ManualFindingDialog />}
      />
      <PageBody className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <Segmented<SevFilter>
            label="Filter by severity"
            value={sev}
            onChange={setSev}
            options={[
              { value: "all", label: "All", count: counts.all ?? 0 },
              ...SEVERITY_ORDER.map((s) => ({
                value: s as SevFilter,
                label: s.charAt(0).toUpperCase() + s.slice(1),
                count: counts[s] ?? 0,
              })),
            ]}
          />
          <div className="ml-auto flex items-center gap-2">
            <Select value={status} onValueChange={(v) => setStatus(v as FindingStatus | "all")}>
              <SelectTrigger aria-label="Filter by status" className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any status</SelectItem>
                {STATUS_FILTERS.map((s) => (
                  <SelectItem key={s} value={s}>{FINDING_STATUS[s].label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={priority} onValueChange={(v) => setPriority(v as Priority | "all")}>
              <SelectTrigger aria-label="Filter by priority" className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any priority</SelectItem>
                {(["p1", "p2", "p3", "p4"] as Priority[]).map((p) => (
                  <SelectItem key={p} value={p}>{PRIORITY[p].label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <Panel className="overflow-hidden">
          <FindingsTable
            rows={rows}
            isPending={query.isPending}
            isError={query.isError}
            error={query.error}
            onRetry={() => void query.refetch()}
            emptyTitle={query.data && query.data.length > 0 ? "No findings match" : "No findings yet"}
            emptyDescription={
              query.data && query.data.length > 0
                ? "Try different filters."
                : "Run a scan on a verified, ready target, or add a finding by hand."
            }
          />
        </Panel>
      </PageBody>
    </div>
  );
}
