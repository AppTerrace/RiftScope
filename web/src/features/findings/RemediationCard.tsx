import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, ClipboardList, Copy } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";

import {
  Badge,
  Button,
  Panel,
  PanelBody,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Skeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { RESOLUTION_STACK } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Finding, ResolutionStack } from "@/lib/types";
import { copyTicket, remediationQuery } from "./remediation";

const STACKS = Object.keys(RESOLUTION_STACK) as ResolutionStack[];

/** A small button that copies `text` and confirms it for a moment. */
function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <button
      type="button"
      aria-label={copied ? "Copied" : label}
      title={label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          window.clearTimeout(timer.current);
          timer.current = window.setTimeout(() => setCopied(false), 1500);
        } catch {
          toast("Couldn't copy", { tone: "error", description: "The browser blocked clipboard access." });
        }
      }}
      className="grid size-6 shrink-0 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:bg-surface-hover hover:text-fg"
    >
      {copied ? <Check className="size-3.5 text-accent-text" /> : <Copy className="size-3.5" />}
    </button>
  );
}

function Section({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <div className="text-2xs font-medium tracking-wide text-fg-subtle uppercase">{label}</div>
      <div className="mt-0.5 text-xs text-fg-muted">{children}</div>
    </div>
  );
}

const hostOf = (url: string) => {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
};

/** How to fix this finding: advice written for what was found (the header,
 *  cookie, parameter or path), a code example for the target's stack, and the
 *  commands that confirm the fix. The same advice the reports print. */
export function RemediationCard({ finding: f }: { finding: Finding }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const canSetStack = can("targets:manage");
  // Viewers without targets:manage can still look at another stack's example.
  const [preview, setPreview] = useState<ResolutionStack | null>(null);

  const query = useQuery({
    ...remediationQuery(f.id, preview),
    // Changing stack swaps the code example in place rather than flashing a skeleton.
    placeholderData: (prev) => prev,
  });

  const setStack = useMutation({
    mutationFn: (stack: ResolutionStack) => api.patch(`/targets/${f.target_id}`, { tech_stack: stack }),
    onSuccess: (_d, stack) => {
      setPreview(null);
      // Every finding of this target now gets this stack's examples.
      qc.invalidateQueries({ queryKey: ["remediation"] });
      qc.invalidateQueries({ queryKey: ["target", f.target_id] });
      toast(`Stack set to ${RESOLUTION_STACK[stack]}`, {
        tone: "success",
        description: "Used for this target's findings and reports.",
      });
    },
    onError: (e) => toast("Stack not saved", { tone: "error", description: (e as ApiError).message }),
  });

  if (query.isPending) {
    return (
      <Panel>
        <PanelHeader title="How to fix it" />
        <PanelBody className="space-y-2" role="status" aria-label="Loading remediation">
          <Skeleton className="w-32" />
          <Skeleton className="w-full" />
          <Skeleton className="w-2/3" />
        </PanelBody>
      </Panel>
    );
  }
  // The finding itself is still useful without advice; don't put an error in its way.
  if (query.isError || !query.data) return null;
  const r = query.data;
  const stackAware = !!r.code_example && ["header", "playbook", "library"].includes(r.source);

  return (
    <Panel aria-label="How to fix it">
      <PanelHeader
        title="How to fix it"
        actions={
          <>
            <Badge tone={r.source === "generic" || r.source === "informational" ? "outline" : "accent"} mono>
              {r.source_label}
            </Badge>
            <Button size="sm" variant="ghost" onClick={() => void copyTicket(f, r)}>
              <ClipboardList /> Copy as ticket
            </Button>
          </>
        }
      />
      <PanelBody>
        <div className="text-sm font-medium text-fg">{r.title}</div>
        {r.summary && r.summary !== f.description && <p className="mt-0.5 text-xs text-fg-muted">{r.summary}</p>}

        <div className="mt-2.5 space-y-2.5">
          {r.short_term && <Section label="Do now">{r.short_term}</Section>}
          {r.permanent_fix && <Section label="Permanent fix">{r.permanent_fix}</Section>}

          {r.code_example && (
            <div>
              <div className="mb-1 flex items-center justify-between gap-2">
                <div className="text-2xs font-medium tracking-wide text-fg-subtle uppercase">
                  Example{r.code_language ? ` · ${r.code_language}` : ""}
                </div>
                {stackAware && (
                  <div className="flex items-center gap-1.5">
                    <span className="text-2xs text-fg-subtle">
                      {canSetStack ? "Target stack" : "Show for"}
                    </span>
                    <span className="w-28">
                      <Select
                        value={preview ?? r.target_stack}
                        disabled={setStack.isPending}
                        onValueChange={(v) => {
                          const stack = v as ResolutionStack;
                          // Whoever manages the target records its stack once, for
                          // everyone and for the reports; others only preview.
                          if (canSetStack) setStack.mutate(stack);
                          else setPreview(stack === r.target_stack ? null : stack);
                        }}
                      >
                        <SelectTrigger aria-label="Technology stack for the example" className="h-[26px] text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {STACKS.map((s) => (
                            <SelectItem key={s} value={s} className="text-xs">
                              {RESOLUTION_STACK[s]}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </span>
                  </div>
                )}
              </div>
              <div className="relative">
                <pre className="overflow-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2.5 pr-9 font-mono text-2xs whitespace-pre text-fg-muted">
                  {r.code_example}
                </pre>
                <span className="absolute top-1 right-1">
                  <CopyButton text={r.code_example} label="Copy example" />
                </span>
              </div>
            </div>
          )}

          {r.engine_advice && <Section label="Scan engine's advice">{r.engine_advice}</Section>}

          {r.verify.length > 0 && (
            <div>
              <div className="text-2xs font-medium tracking-wide text-fg-subtle uppercase">Verify the fix</div>
              <ol className="mt-1 space-y-1.5">
                {r.verify.map((v, i) => (
                  <li key={i} className="text-xs text-fg-muted">
                    {v.run ? (
                      <>
                        <div className="flex items-start gap-1 rounded-[var(--radius-md)] border border-border bg-bg-subtle py-1 pr-1 pl-2.5">
                          <code className="min-w-0 flex-1 py-0.5 font-mono text-2xs break-all text-fg">{v.run}</code>
                          <CopyButton text={v.run} label="Copy command" />
                        </div>
                        <p className="mt-0.5">
                          <span className="text-fg-subtle">Expect: </span>
                          {v.expect}
                        </p>
                      </>
                    ) : (
                      <p>{v.expect}</p>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          )}

          {r.references.length > 0 && (
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              {r.references.map((u) => (
                <a
                  key={u}
                  href={u}
                  target="_blank"
                  rel="noreferrer"
                  title={u}
                  className="text-2xs text-accent-text underline underline-offset-2 hover:opacity-80"
                >
                  {hostOf(u)}
                </a>
              ))}
            </div>
          )}
        </div>
      </PanelBody>
    </Panel>
  );
}
