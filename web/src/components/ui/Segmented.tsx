import * as ToggleGroup from "@radix-ui/react-toggle-group";

import { cn } from "@/lib/cn";

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  count?: number;
}

/** Single-select segmented control (keyboard: arrow keys move, space selects). */
export function Segmented<T extends string>({
  value,
  onChange,
  options,
  label,
  className,
}: {
  value: T;
  onChange: (v: T) => void;
  options: SegmentedOption<T>[];
  label: string;
  className?: string;
}) {
  return (
    <ToggleGroup.Root
      type="single"
      value={value}
      onValueChange={(v) => v && onChange(v as T)}
      aria-label={label}
      className={cn(
        "inline-flex h-8 pointer-coarse:h-[50px] max-w-full items-center gap-0.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-0.5",
        // Too many options for a phone: scroll the strip, not the page.
        "overflow-x-auto [scrollbar-width:none]",
        className,
      )}
    >
      {options.map((o) => (
        <ToggleGroup.Item
          key={o.value}
          value={o.value}
          className={cn(
            "inline-flex h-full shrink-0 items-center gap-1.5 rounded-[var(--radius-sm)] px-2.5 pointer-coarse:px-3 text-xs text-fg-muted",
            "transition-colors duration-[var(--dur-fast)] hover:text-fg",
            "data-[state=on]:bg-surface data-[state=on]:text-fg data-[state=on]:shadow-[0_0_0_1px_var(--border),0_1px_2px_rgb(0_0_0/0.06)]",
          )}
        >
          {o.label}
          {/* The space keeps "All 4" two words for a screen reader; a flex row does not draw it. */}
          {o.count !== undefined && " "}
          {o.count !== undefined && (
            <span className="font-mono text-2xs text-fg-subtle tabular-nums">{o.count.toLocaleString()}</span>
          )}
        </ToggleGroup.Item>
      ))}
    </ToggleGroup.Root>
  );
}
