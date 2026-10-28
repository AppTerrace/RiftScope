import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { Badge, Dialog, DialogContent, SeverityBadge, Spinner, StatusDot } from "@/components/ui";
import { FindingDetailDialog } from "@/features/findings/FindingDetailDialog";
import { absoluteTime } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS, TEST_CLASS } from "@/lib/labels";
import { api } from "@/lib/api";
import type { FindingRow, Scan, TestClass } from "@/lib/types";
import { ScanActions } from "./ScanActions";

function Stat({ label, value, tone }: { label: string; value: React.ReactNode; tone?: "danger" }) {
  return (
    <div className="bg-surface px-3 py-2.5">
      <div className={`text-xl font-medium tabular-nums ${tone === "danger" ? "text-danger" : "text-fg"}`}>
        {value}
      </div>
      <div className="label-mono mt-0.5">{label}</div>
    </div>
  );
}

/** What each check did: requests sent, findings kept, findings the profile filtered out. */
function Coverage({ scan }: { scan: Scan }) {
  const rows = scan.plan.test_classes.map((tc) => ({ tc, c: scan.engines[tc] }));
  const filtered = rows.reduce((n, r) => n + (r.c?.below_floor ?? 0), 0);
  return (
    <div>
      <div className="label-mono mb-1.5">Coverage</div>
      <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border text-xs">
        <div className="grid grid-cols-[1fr_4.5rem_4.5rem_4.5rem] gap-2 px-3 py-1.5 text-fg-subtle">
          <span>Check</span>
          <span className="text-right">Requests</span>
          <span className="text-right">Findings</span>
          <span className="text-right">Filtered</span>
        </div>
        {rows.map(({ tc, c }) => (
          <div key={tc} className="grid grid-cols-[1fr_4.5rem_4.5rem_4.5rem] gap-2 px-3 py-1.5">
            <span className="text-fg">
              {TEST_CLASS[tc as TestClass]?.label ?? tc}
              {c && !c.available && <span className="ml-1.5 text-fg-subtle">· {c.detail || "unavailable"}</span>}
            </span>
            <span className="text-right font-mono tabular-nums text-fg-muted">{c?.requests ?? "—"}</span>
            <span className="text-right font-mono tabular-nums text-fg">{c ? c.findings : "—"}</span>
            <span className="text-right font-mono tabular-nums text-fg-subtle">{c?.below_floor ?? "—"}</span>
          </div>
        ))}
      </div>
      {filtered > 0 && (
        <p className="mt-1.5 text-xs text-fg-muted">
          {filtered} issue{filtered !== 1 ? "s" : ""} below the <span className="font-mono">{scan.severity_floor}</span>{" "}
          severity floor {filtered !== 1 ? "were" : "was"} detected but not reported. Run a Full profile to keep them.
        </p>
      )}
    </div>
  );
}

/** The findings this run produced or re-observed. */
function ScanFindings({ scan }: { scan: Scan }) {
  const [openId, setOpenId] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["scan-findings", scan.id, scan.findings_total],
    queryFn: () => api.get<FindingRow[]>(`/scans/${scan.id}/findings`),
  });
  return (
    <div>
      <div className="label-mono mb-1.5">Findings</div>
      {query.isPending ? (
        <div className="flex items-center gap-2 py-2 text-xs text-fg-muted">
          <Spinner /> Loading findings…
        </div>
      ) : query.isError ? (
        <p className="text-xs text-danger">{(query.error as Error).message}</p>
      ) : query.data.length === 0 ? (
        <p className="text-xs text-fg-muted">This run reported no findings.</p>
      ) : (
        <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
          {query.data.map((f) => (
            <li key={f.id}>
              <button
                type="button"
                className="flex w-full items-start gap-2.5 px-3 py-2 text-left hover:bg-bg-subtle"
                onClick={() => setOpenId(f.id)}
              >
                <SeverityBadge severity={f.severity} />
                <span className="min-w-0">
                  <span className="block text-sm text-fg">{f.title}</span>
                  <span className="block truncate font-mono text-xs text-fg-subtle">
                    {f.cwe}
                    {f.endpoint && ` · ${f.endpoint}${f.param ? `?${f.param}` : ""}`}
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      <FindingDetailDialog findingId={openId} open={!!openId} onOpenChange={(o) => !o && setOpenId(null)} />
    </div>
  );
}

export function ScanDetailDialog({
  scan: initial,
  open,
  onOpenChange,
}: {
  scan: Scan | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  // Keep the detail fresh (and live while running) from the id of the selected row.
  const live = useQuery({
    queryKey: ["scan", initial?.id],
    queryFn: () => api.get<Scan>(`/scans/${initial!.id}`),
    enabled: open && !!initial,
    initialData: initial ?? undefined,
    refetchInterval: (q) =>
      ["approved", "running"].includes((q.state.data as Scan | undefined)?.status ?? "") ? 1200 : false,
  });
  const scan = live.data ?? initial;
  if (!scan) return null;

  const st = SCAN_STATUS[scan.status];
  const blocked = scan.status === "blocked";
  const ran = ["completed", "awaiting_triage"].includes(scan.status);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-2xl"
        title="Scan detail"
        description={
          <span className="flex items-center gap-2">
            <StatusDot tone={st.tone} label={st.label} pulse={scan.status === "running"} />
            <span className="font-mono text-xs">
              · {SCAN_PROFILE[scan.profile].label} · {SCAN_INTENSITY[scan.intensity].label}
            </span>
          </span>
        }
      >
        <div className="space-y-4">
          {(scan.status === "awaiting_approval" || scan.status === "awaiting_triage") && (
            <div className="flex justify-end">
              <ScanActions scan={scan} />
            </div>
          )}

          {blocked ? (
            <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
              <div className="text-sm font-medium text-fg">The gate refused this scan</div>
              <ul className="mt-1.5 space-y-1">
                {scan.blocked_reasons.map((r) => (
                  <li key={r} className="text-xs text-fg-muted">— {r}</li>
                ))}
              </ul>
            </div>
          ) : ran ? (
            <div className="grid grid-cols-4 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border">
              <Stat label="Findings" value={scan.findings_total} />
              <Stat label="New" value={scan.findings_new} />
              <Stat label="Requests" value={scan.requests_made} />
              <Stat label="Blocked" value={scan.requests_blocked} tone={scan.requests_blocked > 0 ? "danger" : undefined} />
            </div>
          ) : scan.status === "running" || scan.status === "approved" ? (
            <div className="flex items-center justify-center gap-2 rounded-[var(--radius-md)] border border-border py-6 text-sm text-fg-muted">
              <Spinner /> Scanning… {scan.requests_made} requests so far
            </div>
          ) : null}

          {ran && <ScanFindings scan={scan} />}
          {ran && Object.keys(scan.engines).length > 0 && <Coverage scan={scan} />}

          {/* The plan the human approved */}
          <div>
            <div className="label-mono mb-1.5">Plan</div>
            <div className="rounded-[var(--radius-md)] border border-border">
              <div className="flex items-center justify-between border-b border-border px-3 py-2 text-xs">
                <span className="text-fg-muted">Severity floor</span>
                <Badge tone="outline" mono>{scan.severity_floor}</Badge>
              </div>
              <div className="flex items-center justify-between border-b border-border px-3 py-2 text-xs">
                <span className="text-fg-muted">Estimated requests</span>
                <span className="font-mono text-fg tabular-nums">{scan.plan.estimated_requests}</span>
              </div>
              <div className="px-3 py-2">
                <div className="flex flex-wrap gap-1">
                  {scan.plan.test_classes.map((tc) => (
                    <Badge key={tc} tone="outline" mono>
                      {TEST_CLASS[tc as TestClass]?.label ?? tc}
                    </Badge>
                  ))}
                </div>
              </div>
              {scan.plan.scoped_endpoints.length > 0 && (
                <div className="border-t border-border px-3 py-2">
                  <div className="label-mono mb-1.5">
                    Focus scope · {scan.plan.scoped_endpoints.length} function
                    {scan.plan.scoped_endpoints.length !== 1 ? "s" : ""}
                  </div>
                  <ul className="space-y-1">
                    {scan.plan.scoped_endpoints.map((ep) => (
                      <li key={ep.function_id} className="flex items-center gap-1.5 text-xs">
                        <Badge tone="outline" mono>{ep.method}</Badge>
                        <span className="font-mono text-fg">{ep.path}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>

          {scan.approved_at && (
            <p className="text-xs text-fg-muted">
              Approved {absoluteTime(scan.approved_at)}
              {scan.decision_note && ` — "${scan.decision_note}"`}
            </p>
          )}
          {scan.error && (
            <p className="rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 font-mono text-xs text-danger">
              {scan.error}
            </p>
          )}

          <dl className="divide-y divide-border border-t border-border text-xs">
            <div className="flex justify-between py-1.5">
              <dt className="text-fg-muted">Started</dt>
              <dd className="font-mono text-fg-muted">{scan.started_at ? absoluteTime(scan.started_at) : "—"}</dd>
            </div>
            <div className="flex justify-between py-1.5">
              <dt className="text-fg-muted">Finished</dt>
              <dd className="font-mono text-fg-muted">{scan.finished_at ? absoluteTime(scan.finished_at) : "—"}</dd>
            </div>
          </dl>
        </div>
      </DialogContent>
    </Dialog>
  );
}
