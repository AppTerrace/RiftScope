import type { HTMLAttributes } from "react";

import { cn } from "@/lib/cn";

type Tone = "neutral" | "accent" | "ok" | "warn" | "danger";

const tones: Record<Tone, string> = {
  neutral: "bg-surface-active text-fg-muted border-border",
  accent: "bg-accent-weak text-accent border-transparent",
  ok: "bg-[color-mix(in_srgb,var(--ok)_14%,transparent)] text-ok border-transparent",
  warn: "bg-[color-mix(in_srgb,var(--warn)_16%,transparent)] text-warn border-transparent",
  danger: "bg-[color-mix(in_srgb,var(--danger)_14%,transparent)] text-danger border-transparent",
};

export function Badge({
  tone = "neutral",
  className,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { tone?: Tone }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-[var(--radius-full)] border px-2 py-0.5",
        "text-xs font-medium whitespace-nowrap",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
}
