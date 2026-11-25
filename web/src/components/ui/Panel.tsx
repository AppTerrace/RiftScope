import type { HTMLAttributes, ReactNode } from "react";

import { cn } from "@/lib/cn";
import { InfoTip } from "./InfoTip";

/** A bordered region. Flat by design: 1px hairline, no drop shadow. */
export function Panel({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return (
    <section
      className={cn("rounded-[var(--radius-lg)] border border-border bg-surface", className)}
      {...props}
    />
  );
}

/** `info` is what the panel is for and how it works: an ⓘ beside the title
 *  opens it, so the panel's body holds the panel's content. */
export function PanelHeader({
  title,
  eyebrow,
  actions,
  info,
  className,
}: {
  title: ReactNode;
  eyebrow?: string;
  actions?: ReactNode;
  info?: ReactNode;
  className?: string;
}) {
  const about = typeof title === "string" ? title : eyebrow ? eyebrow.toLowerCase() : "this panel";
  return (
    <header
      className={cn(
        "flex min-h-10 items-center justify-between gap-3 border-b border-border px-3.5 py-2",
        className,
      )}
    >
      <div className="flex min-w-0 items-baseline gap-2.5">
        {eyebrow && <span className="label-mono">{eyebrow}</span>}
        <div className="flex min-w-0 items-center gap-1.5">
          <h2 className="truncate text-sm font-medium text-fg">{title}</h2>
          {info && <InfoTip label={`About ${about}`}>{info}</InfoTip>}
        </div>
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
