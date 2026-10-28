import type { HTMLAttributes, ReactNode } from "react";

import { cn } from "@/lib/cn";

/** A bordered region. Flat by design: 1px hairline, no drop shadow. */
export function Panel({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return (
    <section
      className={cn("rounded-[var(--radius-lg)] border border-border bg-surface", className)}
      {...props}
    />
  );
}

export function PanelHeader({
  title,
  eyebrow,
  actions,
  className,
}: {
  title: ReactNode;
  eyebrow?: string;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <header
      className={cn(
        "flex min-h-10 items-center justify-between gap-3 border-b border-border px-3.5 py-2",
        className,
      )}
    >
      <div className="flex min-w-0 items-baseline gap-2.5">
        {eyebrow && <span className="label-mono">{eyebrow}</span>}
        <h2 className="truncate text-sm font-medium text-fg">{title}</h2>
      </div>
      {actions && <div className="flex shrink-0 items-center gap-1.5">{actions}</div>}
    </header>
  );
}

/** Filters and search for the table below, between the header and the rows. */
export function PanelToolbar({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "flex flex-wrap items-center gap-2 border-b border-border bg-surface px-3.5 py-2",
        className,
      )}
      {...props}
    />
  );
}

export function PanelBody({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-3.5", className)} {...props} />;
}
