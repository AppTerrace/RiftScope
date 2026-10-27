import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Panel, Segmented } from "@/components/ui";
import { api } from "@/lib/api";
import { SEVERITY_ORDER } from "@/lib/labels";
import type { FindingRow, Severity } from "@/lib/types";
import { FindingsTable } from "./FindingsTable";

type SevFilter = Severity | "all";

export function FindingsPage() {
  const [sev, setSev] = useState<SevFilter>("all");
  const query = useQuery({ queryKey: ["findings"], queryFn: () => api.get<FindingRow[]>("/findings") });

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: query.data?.length ?? 0 };
    for (const f of query.data ?? []) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  }, [query.data]);

  const rows = (query.data ?? []).filter((f) => sev === "all" || f.severity === sev);

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Findings"
        description="Everything the deterministic engine surfaced across your engagements, ranked by severity. The AI never produced these — a human confirms each one."
      />
      <PageBody className="space-y-3">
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
                ? "Try a different severity."
                : "Run a scan on a verified, ready target to surface findings."
            }
          />
        </Panel>
      </PageBody>
    </div>
  );
}
