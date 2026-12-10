import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight } from "lucide-react";
import { useState, type ReactNode } from "react";

import { Badge, Button, Panel, PanelHeader, SeverityBadge } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { dayTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Finding } from "@/lib/types";
import type { FindingDraft } from "@/lib/types_platform";
import { findingPath } from "./lifecycle";

const KEY = ["finding-drafts"];

/** Findings an assistant wrote down with one of the reader's own API tokens,
 *  waiting for the reader to confirm or discard each. A draft is not a
 *  finding: it is in no list, count or report until its owner confirms it,
 *  and only its owner sees it. Nothing is rendered where there is none. */
export function FindingDrafts() {
  const qc = useQueryClient();
  const { can } = useAuth();
  const drafts = useQuery({ queryKey: KEY, queryFn: () => api.get<FindingDraft[]>("/finding-drafts") });
  const [open, setOpen] = useState<string | null>(null);

  const gone = (id: string) =>
    qc.setQueryData<FindingDraft[]>(KEY, (held) => (held ?? []).filter((d) => d.id !== id));
  const confirm = useMutation({
    mutationFn: (d: FindingDraft) => api.post<Finding>(`/finding-drafts/${d.id}/confirm`),
    onSuccess: (finding, d) => {
      gone(d.id);
      void qc.invalidateQueries({ queryKey: ["findings"] });
      toast("Draft confirmed: it is a finding now", {
        tone: "success",
        description: finding.title,
        action: { label: "Open the finding", href: findingPath(finding.id) },
      });
    },
    onError: (e) => toast("Draft not confirmed", { tone: "error", description: (e as ApiError).message }),
  });
  const discard = useMutation({
    mutationFn: (d: FindingDraft) => api.post<void>(`/finding-drafts/${d.id}/discard`),
    onSuccess: (_, d) => {
      gone(d.id);
      toast("Draft discarded", { tone: "success" });
    },
    onError: (e) => toast("Draft not discarded", { tone: "error", description: (e as ApiError).message }),
  });

  const rows = drafts.data ?? [];
  if (rows.length === 0) return null;
  const busy = (d: FindingDraft) =>
    (confirm.isPending && confirm.variables?.id === d.id) || (discard.isPending && discard.variables?.id === d.id);

  return (
    <Panel aria-label="Drafts written through an agent" className="overflow-hidden">
      <PanelHeader
        title="Drafts written through an agent"
        info={
          <>
            <p>
              An assistant connected with one of your API tokens wrote these down. A draft is not a finding: it is
              in no list, count or report, and only you see it.
            </p>
            <p>
              Read it, then confirm it — it becomes a finding you added by hand, under your name — or discard it.
              No assistant can confirm one.
            </p>
          </>
        }
        actions={
          <Badge tone="outline" mono>
            {rows.length} waiting
          </Badge>
        }
      />
      <ul className="divide-y divide-border">
        {rows.map((d) => {
          const shown = open === d.id;
          return (
            <li key={d.id} aria-label={`Draft: ${d.title}`}>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3.5 py-2.5">
                <button
                  type="button"
                  aria-expanded={shown}
                  onClick={() => setOpen(shown ? null : d.id)}
                  // On a phone the title has the row to itself; the two buttons go under it.
                  className="flex min-w-0 flex-1 basis-full items-center gap-2.5 text-left sm:basis-0"
                >
                  {shown ? (
                    <ChevronDown className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
                  ) : (
                    <ChevronRight className="size-3.5 shrink-0 text-fg-subtle" aria-hidden />
                  )}
                  <SeverityBadge severity={d.severity} className="shrink-0" />
                  <span className="min-w-0">
                    <span className="block truncate text-sm font-medium text-fg">{d.title}</span>
                    <span className="block truncate text-xs text-fg-muted">
                      {d.target_label || d.target_hostname} · {d.project_name} · {dayTime(d.created_at)}
                      {d.via_token && (
                        <>
                          {" · token "}
                          <span className="font-mono">{d.via_token}</span>
                        </>
                      )}
                    </span>
                  </span>
                </button>
                <div className="ml-auto flex shrink-0 items-center gap-1.5">
                  <Button size="sm" disabled={busy(d)} onClick={() => discard.mutate(d)}>
                    Discard
                  </Button>
                  {can("findings:write") && (
                    <Button
                      size="sm"
                      variant="primary"
                      loading={confirm.isPending && confirm.variables?.id === d.id}
                      disabled={busy(d)}
                      onClick={() => confirm.mutate(d)}
                    >
                      Confirm
                    </Button>
                  )}
                </div>
              </div>
              {shown && (
                <dl className="grid gap-x-6 gap-y-3 border-t border-border bg-bg-subtle px-3.5 py-3 sm:grid-cols-2">
                  <Part label="Where">
                    <span className="font-mono text-xs break-all">
                      {d.target_hostname}
                      {d.endpoint}
                      {d.param ? ` (${d.param})` : ""}
                    </span>
                  </Part>
                  <Part label="Classified as">
                    {[d.cwe, d.cve, d.owasp_category].filter(Boolean).join(" · ") || "Not classified"}
                    {` · confidence ${d.confidence}`}
                  </Part>
                  <Part label="Description" wide text={d.description} />
                  <Part label="Steps to reproduce" wide text={d.steps_to_reproduce} />
                  <Part label="Evidence" wide text={d.evidence} mono />
                  <Part label="Impact" wide text={d.impact} />
                  <Part label="Remediation" wide text={d.tester_remediation} />
                </dl>
              )}
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

/** One part of what a draft says, as written; a part left empty is left out. */
function Part({
  label,
  text,
  children,
  wide,
  mono,
}: {
  label: string;
  text?: string;
  children?: ReactNode;
  wide?: boolean;
  mono?: boolean;
}) {
  if (text !== undefined && !text.trim()) return null;
  return (
    <div className={wide ? "sm:col-span-2" : undefined}>
      <dt className="label-mono mb-1">{label}</dt>
      <dd className="text-sm text-fg">
        {text !== undefined ? (
          <p className={mono ? "font-mono text-xs break-all whitespace-pre-wrap" : "whitespace-pre-wrap"}>{text}</p>
        ) : (
          children
        )}
      </dd>
    </div>
  );
}
