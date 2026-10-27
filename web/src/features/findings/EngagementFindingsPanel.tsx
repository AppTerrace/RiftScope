import { useQuery } from "@tanstack/react-query";

import { Panel, PanelHeader, Badge } from "@/components/ui";
import { api } from "@/lib/api";
import type { FindingRow } from "@/lib/types";
import { FindingsTable } from "./FindingsTable";

export function EngagementFindingsPanel({ engagementId }: { engagementId: string }) {
  const query = useQuery({
    queryKey: ["engagement-findings", engagementId],
    queryFn: () => api.get<FindingRow[]>(`/engagements/${engagementId}/findings`),
  });
  const open = (query.data ?? []).filter((f) => f.status === "open" || f.status === "confirmed").length;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Results"
        title="Findings"
        actions={
          query.data && query.data.length > 0 ? (
            <Badge tone={open > 0 ? "outline" : "accent"} mono>
              {open} open
            </Badge>
          ) : undefined
        }
      />
      <FindingsTable
        rows={query.data}
        isPending={query.isPending}
        isError={query.isError}
        error={query.error}
        onRetry={() => void query.refetch()}
        showHost={false}
      />
    </Panel>
  );
}
