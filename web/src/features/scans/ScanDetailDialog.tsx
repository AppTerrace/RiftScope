import {
  Badge,
  Dialog,
  DialogContent,
  StatusDot,
} from "@/components/ui";
import { absoluteTime } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_STATUS, TEST_CLASS } from "@/lib/labels";
import type { Scan, TestClass } from "@/lib/types";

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

export function ScanDetailDialog({
  scan,
  open,
  onOpenChange,
}: {
  scan: Scan | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  if (!scan) return null;
  const st = SCAN_STATUS[scan.status];
  const blocked = scan.status === "blocked";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-lg"
        title="Scan detail"
        description={
          <span className="flex items-center gap-2">
            <StatusDot tone={st.tone} label={st.label} />
            <span className="font-mono text-xs">· {SCAN_INTENSITY[scan.intensity].label}</span>
          </span>
        }
      >
        <div className="space-y-4">
          {blocked ? (
            <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
              <div className="text-sm font-medium text-fg">The gate refused this scan</div>
              <ul className="mt-1.5 space-y-1">
                {scan.blocked_reasons.map((r) => (
                  <li key={r} className="text-xs text-fg-muted">— {r}</li>
                ))}
              </ul>
            </div>
          ) : (
            <div className="grid grid-cols-4 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border">
              <Stat label="Findings" value={scan.findings_total} />
              <Stat label="New" value={scan.findings_new} />
              <Stat label="Requests" value={scan.requests_made} />
              <Stat label="Blocked" value={scan.requests_blocked} tone={scan.requests_blocked > 0 ? "danger" : undefined} />
            </div>
          )}

          <div>
            <div className="label-mono mb-1.5">Checks run</div>
            <div className="flex flex-wrap gap-1">
              {scan.test_classes.map((tc) => (
                <Badge key={tc} tone="outline" mono>
                  {TEST_CLASS[tc as TestClass]?.label ?? tc}
                </Badge>
              ))}
            </div>
          </div>

          {Object.keys(scan.engines).length > 0 && (
            <div>
              <div className="label-mono mb-1.5">External engines</div>
              <dl className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
                {Object.entries(scan.engines).map(([name, info]) => (
                  <div key={name} className="flex items-center justify-between px-3 py-2 text-xs">
                    <dt className="text-fg capitalize">{name}</dt>
                    <dd className={info.available ? "text-fg-muted" : "text-fg-subtle"}>
                      {info.available ? `${info.findings} findings` : info.detail}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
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
