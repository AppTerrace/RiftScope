import { ChevronDown } from "lucide-react";
import { Link } from "react-router-dom";

import { Button, Popover, PopoverContent, PopoverTrigger } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import {
  stateFix,
  targetState,
  type StateFixTarget,
  type TargetState,
  type TargetStateInput,
} from "@/lib/targetState";

/** accent: it can be scanned; warning: someone can unlock it; neutral: it is over. */
const TONE: Record<TargetState["tone"], string> = {
  accent: "border-accent-line/50 bg-accent-weak text-accent-text",
  warning:
    "border-transparent bg-[color-mix(in_srgb,var(--sev-medium)_12%,var(--surface))] text-[var(--sev-medium)]",
  neutral: "border-transparent bg-surface-active text-fg-muted",
};

const chip =
  "inline-flex h-6 items-center gap-1 rounded-[var(--radius-sm)] border px-2 text-xs font-medium whitespace-nowrap";

function why(state: TargetState): string {
  if (state.key === "ready") return "Why this target can be scanned";
  if (state.key === "app") return "Why this app is not scanned";
  return "Why this target cannot be scanned now";
}

/** The one answer to "can this target be scanned now?" (lib/targetState): a
 *  chip in place of the Verification, Status and Gate badges and columns.
 *
 *  A click opens its reasons, who can lift them and the reader's own way to
 *  do it. The click, and every click inside what it opens, stays with the
 *  chip: a row that opens on a click is not opened by it. */
export function TargetStateChip({
  target,
  className,
}: {
  target: TargetStateInput & StateFixTarget;
  className?: string;
}) {
  const { can } = useAuth();
  const state = targetState(target);
  const fix = stateFix(target, state.key, can);
  const stop = (e: { stopPropagation: () => void }) => e.stopPropagation();
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-haspopup="dialog"
          // The state and why, in one name: a reader hears both before opening it.
          aria-label={`${state.label}: ${state.reasons.join(" ")}`}
          className={cn(
            chip,
            "cursor-pointer pr-1.5 transition-colors hover:brightness-95 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--ring)]",
            TONE[state.tone],
            className,
          )}
          onClick={stop}
          onKeyDown={stop}
        >
          {state.label}
          <ChevronDown aria-hidden className="size-3 opacity-70" />
        </button>
      </PopoverTrigger>
      <PopoverContent
        align="start"
        aria-label={why(state)}
        onClick={stop}
        onKeyDown={stop}
        className="w-max max-w-[min(22rem,calc(100vw-2rem))] space-y-2 text-sm/[1.45] text-fg-muted"
      >
        <p className="font-medium text-fg">{state.label}</p>
        {state.reasons.length === 1 ? (
          <p>{state.reasons[0]}</p>
        ) : (
          <ul className="list-disc space-y-0.5 pl-4">
            {state.reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        )}
        {fix.who && <p className="text-xs">{fix.who}</p>}
        {fix.action && (
          <Button asChild size="sm" variant={state.key === "ready" ? "secondary" : "primary"}>
            <Link to={fix.action.to}>{fix.action.label}</Link>
          </Button>
        )}
      </PopoverContent>
    </Popover>
  );
}
