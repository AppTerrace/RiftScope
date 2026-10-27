import type { HTMLAttributes } from "react";

import { cn } from "@/lib/cn";

type Tone = "neutral" | "accent" | "outline" | "danger" | "inverse";

const tones: Record<Tone, string> = {
  neutral: "bg-surface-active text-fg-muted border-transparent",
  accent: "bg-accent-weak text-accent-text border-accent-line/50",
  outline: "bg-transparent text-fg-muted border-border",
  danger: "bg-danger-weak text-danger border-transparent",
  inverse: "bg-inverse text-inverse-fg border-transparent",
};

export function Badge({
  tone = "neutral",
  mono,
  className,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { tone?: Tone; mono?: boolean }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center gap-1 rounded-[var(--radius-sm)] border px-1.5 whitespace-nowrap",
        "[&_svg]:size-3 [&_svg]:shrink-0",
        mono ? "font-mono text-2xs tracking-[0.02em] uppercase" : "text-xs font-medium",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
}

type DotTone = "accent" | "neutral" | "danger" | "pending";

/** A status dot with a text label — never color alone. */
export function StatusDot({
  tone = "neutral",
  label,
  pulse,
  className,
}: {
  tone?: DotTone;
  label: string;
  pulse?: boolean;
  className?: string;
}) {
  const dot = {
    accent: "bg-accent-line",
    neutral: "bg-fg-subtle",
    danger: "bg-danger",
    pending: "border border-fg-subtle bg-transparent",
  }[tone];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs text-fg-muted", className)}>
      <span
        aria-hidden
        className={cn("size-1.5 rounded-full", dot, pulse && "animate-[rs-pulse_1.6s_ease-in-out_infinite]")}
      />
      {label}
    </span>
  );
}
