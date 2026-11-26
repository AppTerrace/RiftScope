import { InfoTip } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { TargetState } from "@/lib/targetState";

const TONE: Record<TargetState["tone"], string> = {
  accent: "bg-accent-weak text-accent-text",
  warning: "text-sev-medium bg-[color-mix(in_srgb,var(--sev-medium)_14%,var(--surface))]",
  neutral: "bg-surface-active text-fg-muted",
};

/** Whether a target can be scanned now, as one chip; why, behind its ⓘ. */
export function TargetStateChip({ state, name }: { state: TargetState; name: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className={cn(
          "inline-flex h-5 items-center rounded-[var(--radius-sm)] px-1.5 text-xs font-medium whitespace-nowrap",
          TONE[state.tone],
        )}
      >
        {state.label}
      </span>
      {state.reasons.length > 0 && (
        <InfoTip label={`Why ${name}: ${state.label}`} title={state.label}>
          <ul className="space-y-0.5">
            {state.reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </InfoTip>
      )}
    </span>
  );
}
