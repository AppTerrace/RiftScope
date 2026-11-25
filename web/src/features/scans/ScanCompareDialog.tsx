import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { Badge, Dialog, DialogContent, ErrorState, InfoTip, SeverityBadge, Spinner } from "@/components/ui";
import { FindingDetailDialog } from "@/features/findings/FindingDetailDialog";
import { api } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import { FINDING_STATUS, SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import type { ScanRow } from "@/lib/types";
import type { ScanComparison, ScanFindingBrief } from "@/lib/types_scans";
import { orderForCompare } from "./queue";

function ScanLabel({ scan, heading }: { scan: ScanRow; heading: string }) {
  return (
    <div className="min-w-0 bg-surface px-3 py-2">
      <div className="label-mono">{heading}</div>
      <div className="mt-0.5 text-sm text-fg">
        {SCAN_PROFILE[scan.profile].label} · {SCAN_INTENSITY[scan.intensity].label}
      </div>
      <div className="font-mono text-xs text-fg-muted tabular-nums">
        {absoluteTime(scan.finished_at ?? scan.created_at)} · {scan.findings_total} finding
        {scan.findings_total === 1 ? "" : "s"}
      </div>
    </div>
  );
}

function Group({
  title,
  hint,
  findings,
  onOpen,
}: {
  title: string;
  hint: string;
  findings: ScanFindingBrief[];
  onOpen: (id: string) => void;
}) {
  return (
    <section aria-label={title}>
      <div className="mb-1.5 flex items-baseline justify-between gap-2">
        <span className="label-mono">
          {title} · {findings.length}
        </span>
        <span className="text-xs text-fg-subtle">{hint}</span>
      </div>
      {findings.length === 0 ? (
        <p className="text-xs text-fg-muted">None.</p>
      ) : (
        <ul className="max-h-56 divide-y divide-border overflow-auto rounded-[var(--radius-md)] border border-border">
          {findings.map((f) => (
            <li key={f.id}>
              <button
                type="button"
                className="flex w-full items-start gap-2.5 px-3 py-2 text-left hover:bg-bg-subtle"
                onClick={() => onOpen(f.id)}
              >
                <SeverityBadge severity={f.severity} />
                <span className="min-w-0 flex-1">
                  <span className="block text-sm text-fg">{f.title}</span>
                  <span className="block truncate font-mono text-xs text-fg-subtle">
                    {[f.cwe, f.endpoint].filter(Boolean).join(" · ")}
                  </span>
                </span>
                <Badge tone="outline" mono>
                  {FINDING_STATUS[f.status].label}
                </Badge>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** Two scans of one target side by side: what only the earlier one reported,
 *  what only the later one did, and what both did. */
export function ScanCompareDialog({
  scans,
  open,
  onOpenChange,
}: {
  /** Any order; the dialog shows the older one first. */
  scans: [ScanRow, ScanRow] | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const [findingId, setFindingId] = useState<string | null>(null);
  const pair = scans ? orderForCompare(scans) : null;
  const query = useQuery({
    queryKey: ["scan-compare", pair?.[0].id, pair?.[1].id],
    queryFn: () => api.get<ScanComparison>(`/scans/${pair![0].id}/compare/${pair![1].id}`),
    enabled: open && !!pair,
  });
  if (!pair) return null;
  const [earlier, later] = pair;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        style={{ maxWidth: "48rem" }}
        title="Compare scans"
        description="The findings each run reported, with their severity and status as they are now."
      >
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border">
            <ScanLabel scan={earlier} heading="Earlier scan" />
            <ScanLabel scan={later} heading="Later scan" />
          </div>
          {query.isPending ? (
            <div className="flex items-center gap-2 py-2 text-xs text-fg-muted">
              <Spinner /> Comparing…
            </div>
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : (
            <>
              <Group
                title="Only in the later scan"
                hint="Appeared since"
                findings={query.data.only_b}
                onOpen={setFindingId}
              />
              <Group
                title="Only in the earlier scan"
                hint="Not reported again"
                findings={query.data.only_a}
                onOpen={setFindingId}
              />
              <Group title="In both" hint="Still reported" findings={query.data.both} onOpen={setFindingId} />
              <p className="flex items-center gap-1.5 text-xs text-fg-muted">
                “Only in the earlier scan” is not proof of a fix.
                <InfoTip label="About comparing scans">
                  A later scan with a narrower profile, selection or scope did not look for everything the
                  earlier one did. A completed scan&apos;s own “What changed” counts only what it could have
                  seen again.
                </InfoTip>
              </p>
            </>
          )}
        </div>
        <FindingDetailDialog findingId={findingId} open={!!findingId} onOpenChange={(o) => !o && setFindingId(null)} />
      </DialogContent>
    </Dialog>
  );
}
