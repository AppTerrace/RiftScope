import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Crosshair } from "lucide-react";
import { useState } from "react";

import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  Input,
  LoadingState,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, relativeTime } from "@/lib/format";
import { CONFIDENCE, ENGINE_LABEL, FINDING_STATUS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Finding, FindingStatus } from "@/lib/types";

const STATUSES: FindingStatus[] = [
  "open",
  "confirmed",
  "false_positive",
  "remediated",
  "risk_accepted",
];

function Meta({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 px-3.5 py-2">
      <dt className="text-xs text-fg-muted">{label}</dt>
      <dd className="text-right">{children}</dd>
    </div>
  );
}

export function FindingDetailDialog({
  findingId,
  open,
  onOpenChange,
}: {
  findingId: string | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { can } = useAuth();
  const canTriage = can("findings:triage");

  const query = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => api.get<Finding>(`/findings/${findingId}`),
    enabled: open && !!findingId,
  });
  const f = query.data;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-xl"
        title={f?.title ?? "Finding"}
        description={
          f ? (
            <span className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={f.severity} />
              <Badge tone="outline" mono>{f.cwe}</Badge>
              {f.owasp_category && <Badge tone="outline" mono>{f.owasp_category}</Badge>}
              <Badge tone="outline" mono>{ENGINE_LABEL[f.engine]}</Badge>
            </span>
          ) : undefined
        }
      >
        {query.isPending || !f ? (
          <LoadingState label="Loading finding" />
        ) : (
          <div className="space-y-4">
            <p className="text-sm text-fg-muted">{f.description}</p>

            {f.trace && (
              <div className="rounded-[var(--radius-md)] border border-accent-line/40 bg-accent-weak/40 p-3">
                <div className="flex items-center gap-1.5">
                  <Crosshair className="size-3.5 text-accent-text" />
                  <span className="label-mono text-accent-text">Focus scan · traced to function</span>
                </div>
                <div className="mt-1.5 flex items-center gap-1.5">
                  <Badge tone="outline" mono>{f.trace.method}</Badge>
                  <span className="font-mono text-xs text-fg">{f.trace.path}</span>
                </div>
                <p className="mt-1 text-xs text-fg-muted">
                  {f.trace.function_name}
                </p>
                <p className="mt-1 text-xs text-fg-subtle">
                  Spec section <span className="text-fg-muted">{f.trace.source_section || "—"}</span>
                  {" · "}
                  <span className="font-mono">{f.trace.spec_filename}</span>
                </p>
              </div>
            )}

            <dl className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
              <Meta label="Location">
                <span className="font-mono text-xs text-fg">
                  {f.endpoint}
                  {f.param && <span className="text-fg-subtle"> · {f.param}</span>}
                </span>
              </Meta>
              <Meta label="CVSS">
                <span className="font-mono text-xs text-fg tabular-nums">
                  {f.cvss_score.toFixed(1)}
                  <span className="ml-1.5 text-fg-subtle">{f.cvss_vector}</span>
                </span>
              </Meta>
              <Meta label="Confidence">
                <span className="text-sm text-fg">{CONFIDENCE[f.confidence]}</span>
              </Meta>
              <Meta label="Observed">
                <span className="text-xs text-fg-muted" title={absoluteTime(f.last_seen_at)}>
                  {f.times_seen}× · last {relativeTime(f.last_seen_at)}
                </span>
              </Meta>
            </dl>

            <div>
              <div className="label-mono mb-1.5">Evidence (redacted)</div>
              <pre className="max-h-48 overflow-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3 font-mono text-xs whitespace-pre-wrap text-fg-muted">
                {f.evidence || "No evidence captured."}
              </pre>
            </div>

            <div className="border-t border-border pt-4">
              <div className="label-mono mb-2">Triage</div>
              {canTriage ? (
                <TriageForm key={f.id} finding={f} />
              ) : (
                <Badge tone={FINDING_STATUS[f.status].tone === "accent" ? "accent" : "neutral"}>
                  {FINDING_STATUS[f.status].label}
                </Badge>
              )}
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}


function TriageForm({ finding }: { finding: Finding }) {
  const qc = useQueryClient();
  const [status, setStatus] = useState<FindingStatus>(finding.status);
  const [note, setNote] = useState(finding.triage_note);

  const triage = useMutation({
    mutationFn: () =>
      api.patch<Finding>(`/findings/${finding.id}`, { status, triage_note: note }),
    onSuccess: (updated) => {
      qc.invalidateQueries({ queryKey: ["finding", finding.id] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["engagement-findings"] });
      toast(`Marked ${FINDING_STATUS[updated.status].label.toLowerCase()}`, { tone: "success" });
    },
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });

  const dirty = status !== finding.status || note !== finding.triage_note;

  return (
    <div className="space-y-2.5">
      <Select value={status} onValueChange={(v) => setStatus(v as FindingStatus)}>
        <SelectTrigger aria-label="Finding status">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {STATUSES.map((s) => (
            <SelectItem key={s} value={s}>
              {FINDING_STATUS[s].label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Input
        placeholder="Note (optional) — why confirmed, accepted, or dismissed"
        value={note}
        onChange={(e) => setNote(e.target.value)}
      />
      <Button size="sm" variant="primary" disabled={!dirty} loading={triage.isPending} onClick={() => triage.mutate()}>
        Save triage
      </Button>
    </div>
  );
}
