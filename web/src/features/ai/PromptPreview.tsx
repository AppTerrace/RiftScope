import { useQuery } from "@tanstack/react-query";
import { ChevronDown, EyeOff, ScanEye } from "lucide-react";
import { useState } from "react";

import { Spinner } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import type { AgentKind, AiPreview } from "@/lib/types_ext";

function whereItGoes(p: AiPreview): string {
  if (!p.model_called) {
    // A model is configured, and this one is not its to answer: say why.
    const why = p.note ? `No model is called: ${p.note}.` : "No model is called.";
    return `${why} The built-in proposer works from this, on this installation.`;
  }
  // Outside: a hosted model, or a self-hosted one at a public address.
  return p.leaves_installation
    ? "This is sent to a model outside this installation."
    : "This is sent to your self-hosted model. It does not leave your network.";
}

/** Exactly what a proposal for this subject would hand a model — redacted,
 *  stored credentials masked, fenced as data — before anyone asks for it.
 *  Fetched only when opened; opening it asks no model and stores nothing. */
export function PromptPreview({ agent, subjectId }: { agent: AgentKind; subjectId: string }) {
  const [open, setOpen] = useState(false);
  const q = useQuery({
    queryKey: ["ai-preview", agent, subjectId],
    queryFn: () => api.get<AiPreview>(`/ai/preview?agent=${agent}&subject_id=${subjectId}`),
    enabled: open,
    // What the subject holds can change between two looks.
    staleTime: 0,
  });
  const p = q.data;
  const masked = p ? Object.entries(p.redaction).filter(([, n]) => n > 0) : [];
  const total = masked.reduce((sum, [, n]) => sum + n, 0);

  return (
    <div className="rounded-[var(--radius-md)] border border-border">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm text-fg hover:bg-surface-hover"
      >
        <ScanEye className="size-4 shrink-0 text-fg-muted" aria-hidden />
        <span className="flex-1">See what the model receives</span>
        <ChevronDown className={`size-4 text-fg-subtle transition-transform ${open ? "rotate-180" : ""}`} aria-hidden />
      </button>
      {open && (
        <div className="space-y-2 border-t border-border px-3 py-2.5">
          {q.isPending ? (
            <Spinner />
          ) : q.isError ? (
            <p role="alert" className="text-sm text-danger">
              {(q.error as ApiError).message}
            </p>
          ) : (
            p && (
              <>
                <p className="text-sm text-fg">{whereItGoes(p)}</p>
                <p className="flex flex-wrap items-center gap-x-1.5 text-xs text-fg-muted">
                  <EyeOff className="size-3 shrink-0" aria-hidden />
                  {total === 0
                    ? "Nothing in it needed masking."
                    : `${total} value${total === 1 ? "" : "s"} masked: ${masked.map(([k, n]) => `${k.replace(/_/g, " ")} ${n}`).join(", ")}.`}
                  {p.calls > 1 && ` The first of ${p.calls} calls is shown.`}
                </p>
                <PromptText label="Task and data" text={p.user} />
                <PromptText label="Standing instructions" text={p.system} />
              </>
            )
          )}
        </div>
      )}
    </div>
  );
}

/** Model input, as text only: it quotes a target's content. */
function PromptText({ label, text }: { label: string; text: string }) {
  return (
    <div>
      <div className="label-mono mb-1">{label}</div>
      <pre
        aria-label={`${label} for the model`}
        className="max-h-56 overflow-auto rounded-[var(--radius-sm)] bg-bg-subtle px-2 py-1.5 font-mono text-2xs [overflow-wrap:anywhere] whitespace-pre-wrap text-fg"
      >
        {text}
      </pre>
    </div>
  );
}
