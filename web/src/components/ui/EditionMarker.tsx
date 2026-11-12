import { cn } from "@/lib/cn";
import { Badge } from "./Badge";
import { Tooltip } from "./Tooltip";

/** Marks something the edition in force does not include with the edition
 *  that adds it: "Standard". The reason is in a tooltip and in the accessible
 *  name; the marker takes focus, so the keyboard reaches the tooltip too. */
export function EditionMarker({
  label,
  reason,
  className,
}: {
  label: string;
  reason: string;
  className?: string;
}) {
  return (
    <Tooltip content={reason}>
      <button
        type="button"
        aria-label={`${label}: ${reason}`}
        className={cn("inline-flex shrink-0 cursor-default rounded-[var(--radius-sm)]", className)}
      >
        <Badge tone="outline" mono>
          {label}
        </Badge>
      </button>
    </Tooltip>
  );
}
