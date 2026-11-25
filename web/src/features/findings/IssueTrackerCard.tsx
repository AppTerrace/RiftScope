import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, RefreshCw, Ticket } from "lucide-react";
import { useState } from "react";

import { Badge, Button, Checkbox, InfoTip, Label } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { absoluteTime, dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import type { FindingIssue, TrackerProvider } from "@/lib/types_platform";

const TRACKER: Record<TrackerProvider, string> = { jira: "Jira", github: "GitHub" };

/** A finding's issue in the project's tracker: create it, open it, or pull its
 *  state. Renders nothing when the project has no tracker and no issue was
 *  ever filed. */
export function IssueTrackerCard({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canTriage = can("findings:triage");
  const [includeEvidence, setIncludeEvidence] = useState(false);

  const query = useQuery({
    queryKey: ["finding-issue", f.id],
    queryFn: () => api.get<FindingIssue>(`/findings/${f.id}/issue`),
  });
  // Filing and syncing need the edition; asked only when there is a tracker to use.
  const licensed = useEntitlements({ enabled: canTriage && !!query.data?.tracker }).has("trackers");

  const done = (data: FindingIssue) => {
    qc.setQueryData(["finding-issue", f.id], data);
    // A sync can move the finding to fix-claimed.
    void qc.invalidateQueries({ queryKey: ["finding", f.id] });
    void qc.invalidateQueries({ queryKey: ["findings"] });
  };

  const create = useMutation({
    mutationFn: () => api.post<FindingIssue>(`/findings/${f.id}/issue`, { include_evidence: includeEvidence }),
    onSuccess: (data) => {
      done(data);
      toast(`Issue ${data.link?.external_key ?? ""} created`, {
        tone: "success",
        description: includeEvidence ? "The redacted evidence was included." : "Evidence was not included.",
      });
    },
    onError: (e) => toast("Issue not created", { tone: "error", description: (e as ApiError).message }),
  });
  const sync = useMutation({
    mutationFn: () => api.post<FindingIssue>(`/findings/${f.id}/issue/sync`),
    onSuccess: (data) => {
      done(data);
      toast(`Issue is ${data.link?.state_detail || data.link?.state || "synced"}`, { tone: "success" });
    },
    onError: (e) => toast("Sync failed", { tone: "error", description: (e as ApiError).message }),
  });

  const data = query.data;
  if (!data || (!data.tracker && !data.link)) return null;
  const { link, tracker } = data;
  if (!link && !canTriage) return null;

  return (
    <div className="rounded-[var(--radius-md)] border border-border p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <div className="label-mono flex items-center gap-1.5">
            <Ticket className="size-3.5" aria-hidden />
            Issue tracker
          </div>
          {canTriage && tracker && <EditionBadge feature="trackers" />}
        </div>
        {link ? (
          <Badge tone={link.state === "closed" ? "accent" : "outline"} mono>
            {link.state_detail || link.state}
          </Badge>
        ) : (
          tracker && (
            <Badge tone="outline" mono>
              {TRACKER[tracker]}
            </Badge>
          )
        )}
      </div>

      {link ? (
        <>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <Button size="sm" asChild>
              <a href={link.url} target="_blank" rel="noreferrer noopener">
                <ExternalLink />
                View {TRACKER[link.provider]} issue {link.provider === "github" ? `#${link.external_key}` : link.external_key}
              </a>
            </Button>
            {canTriage && tracker === link.provider && (
              <Button size="sm" variant="ghost" loading={sync.isPending} disabled={!licensed} onClick={() => sync.mutate()}>
                <RefreshCw />
                Sync
              </Button>
            )}
          </div>
          <p className="mt-2 text-xs text-fg-muted">
            {link.last_synced_at ? (
              <span title={absoluteTime(link.last_synced_at)}>State checked {dateTime(link.last_synced_at)}.</span>
            ) : (
              "State not checked yet."
            )}{" "}
            {link.state === "closed" &&
              "Closing the issue claims the fix; a retest here is what verifies and closes the finding."}
            {tracker !== link.provider && " The project is no longer connected to this tracker, so it is not synced."}
          </p>
          {link.sync_error && <p className="mt-1 font-mono text-xs break-words text-danger">{link.sync_error}</p>}
        </>
      ) : (
        <div className="mt-2 space-y-2">
          <div className="flex items-start gap-2.5">
            <Checkbox
              id="issue-evidence"
              checked={includeEvidence}
              onCheckedChange={(v) => setIncludeEvidence(v === true)}
              className="mt-0.5"
            />
            <div className="flex items-center gap-1.5">
              <Label htmlFor="issue-evidence" className="text-sm text-fg">
                Include evidence
              </Label>
              <InfoTip label="About Include evidence">
                Off by default: the issue gets the title, severity, description, remediation summary and a link back —
                not the captured evidence.
              </InfoTip>
            </div>
          </div>
          <Button size="sm" loading={create.isPending} disabled={!licensed} onClick={() => create.mutate()}>
            <Ticket />
            Create {tracker ? TRACKER[tracker] : ""} issue
          </Button>
        </div>
      )}
    </div>
  );
}
