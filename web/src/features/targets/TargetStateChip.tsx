import { InfoTip, Tooltip } from "@/components/ui";
import { cn } from "@/lib/cn";
import { targetState, type TargetState, type TargetStateInput } from "@/lib/targetState";

/** accent: it can be scanned; warning: someone can unlock it; neutral: it is over. */
const TONE: Record<TargetState["tone"], string> = {
  accent: "border-accent-line/50 bg-accent-weak text-accent-text",
  warning:
    "border-transparent bg-[color-mix(in_srgb,var(--sev-medium)_12%,var(--surface))] text-[var(--sev-medium)]",
  neutral: "border-transparent bg-surface-active text-fg-muted",
};

const chip = "inline-flex h-6 items-center gap-1 rounded-[var(--radius-sm)] border px-2 text-xs font-medium whitespace-nowrap";

function why(state: TargetState): string {
  if (state.key === "ready") return "Why this target can be scanned";
  if (state.key === "app") return "Why this app is not scanned";
  return "Why this target cannot be scanned now";
}

function Reasons({ reasons }: { reasons: string[] }) {
  return reasons.length === 1 ? (
    <p>{reasons[0]}</p>
  ) : (
    <ul className="list-disc space-y-0.5 pl-4">
      {reasons.map((r) => (
        <li key={r}>{r}</li>
      ))}
    </ul>
  );
}

/** The one answer to "can this target be scanned now?" (lib/targetState): a
 *  chip in place of the Verification, Status and Gate badges and columns.
 *
 *  In a list the reasons are its tooltip, and the chip takes focus so the
 *  keyboard reaches them; with `info` (a page's header) they open from an ⓘ
 *  inside the chip, on a click. */
export function TargetStateChip({
  target,
  info = false,
  className,
}: {
  target: TargetStateInput;
  info?: boolean;
  className?: string;
}) {
  const state = targetState(target);
  if (info) {
    return (
      <span className={cn(chip, "pr-1", TONE[state.tone], className)}>
        {/* The reasons on hover too; the ⓘ is for a click, a tap or the keyboard. */}
        <span title={state.reasons.join(" · ")}>{state.label}</span>
        <InfoTip label={why(state)} className="text-current hover:text-current data-[state=open]:text-current">
          <Reasons reasons={state.reasons} />
        </InfoTip>
      </span>
    );
  }
  return (
    <Tooltip content={state.reasons.join(" · ")}>
      <button
        type="button"
        aria-label={`${state.label}: ${state.reasons.join(" ")}`}
        className={cn(chip, "cursor-default", TONE[state.tone], className)}
        onClick={(e) => e.stopPropagation()}
      >
        {state.label}
      </button>
    </Tooltip>
  );
}
