import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  EmptyState,
  ErrorState,
  LoadingState,
  Segmented,
} from "@/components/ui";
import { api } from "@/lib/api";
import { RESOLUTION_STACK } from "@/lib/labels";
import type { ResolutionGuide, ResolutionStack } from "@/lib/types";

type StackFilter = ResolutionStack | "all";

export function ResolutionLibraryPage() {
  const [stack, setStack] = useState<StackFilter>("all");
  const query = useQuery({
    queryKey: ["resolutions"],
    queryFn: () => api.get<ResolutionGuide[]>("/resolutions"),
  });

  const stacks = Array.from(new Set((query.data ?? []).map((g) => g.stack)));
  const rows = (query.data ?? []).filter((g) => stack === "all" || g.stack === stack);

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Resolution library"
        description="Remediation guidance keyed by CWE × stack: a short-term mitigation to buy time and a permanent fix with a code example. A finding shows the guide for its CWE when nothing more specific applies; findings from the built-in checks get advice written for exactly what was found."
      />
      <PageBody className="space-y-4">
        <Segmented<StackFilter>
          label="Filter by stack"
          value={stack}
          onChange={setStack}
          options={[
            { value: "all", label: "All stacks" },
            ...stacks.map((s) => ({ value: s as StackFilter, label: RESOLUTION_STACK[s] })),
          ]}
        />

        {query.isPending ? (
          <LoadingState label="Loading library" />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState title="No guidance" description="No resolution guides for this stack." />
        ) : (
          <div className="grid grid-cols-[minmax(0,1fr)] gap-3 lg:grid-cols-2">
            {rows.map((g) => (
              <GuideCard key={g.id} guide={g} />
            ))}
          </div>
        )}
      </PageBody>
    </div>
  );
}

function GuideCard({ guide: g }: { guide: ResolutionGuide }) {
  return (
    <div className="flex flex-col rounded-[var(--radius-lg)] border border-border bg-surface p-4">
      <div className="flex items-center gap-2">
        <Badge tone="outline" mono>{g.cwe}</Badge>
        <Badge tone="neutral" mono>{RESOLUTION_STACK[g.stack]}</Badge>
      </div>
      <div className="mt-2 text-sm font-medium text-fg">{g.title}</div>
      {g.summary && <p className="mt-1 text-xs text-fg-muted">{g.summary}</p>}

      <div className="mt-3 space-y-2.5">
        <div>
          <div className="text-2xs font-medium tracking-wide text-fg-subtle uppercase">Short-term mitigation</div>
          <p className="mt-0.5 text-xs text-fg-muted">{g.short_term}</p>
        </div>
        <div>
          <div className="text-2xs font-medium tracking-wide text-fg-subtle uppercase">Permanent fix</div>
          <p className="mt-0.5 text-xs text-fg-muted">{g.permanent_fix}</p>
        </div>
        {g.code_example && (
          <pre className="overflow-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 font-mono text-2xs whitespace-pre text-fg-muted">
            {g.code_example}
          </pre>
        )}
      </div>

      {g.references.length > 0 && (
        <div className="mt-auto flex flex-wrap gap-2 pt-3">
          {g.references.map((r) => (
            <a key={r} href={r} target="_blank" rel="noreferrer" className="text-2xs text-accent-text underline underline-offset-2 hover:opacity-80">
              {new URL(r).hostname}
            </a>
          ))}
        </div>
      )}
    </div>
  );
}
