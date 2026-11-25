import type { ReactNode } from "react";

import { InfoTip } from "@/components/ui/InfoTip";

/** `description` is one line under the title; `info` is the rest — how the
 *  page works, what it will not do — behind an ⓘ beside the title. */
export function PageHeader({
  eyebrow,
  title,
  description,
  info,
  actions,
  children,
}: {
  eyebrow?: string;
  title: string;
  description?: ReactNode;
  info?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="border-b border-border bg-surface px-4 pt-5 sm:px-6">
      <div className="flex flex-col gap-3 pb-4 sm:flex-row sm:items-end sm:justify-between sm:gap-6">
        <div className="min-w-0">
          {eyebrow && <div className="label-mono mb-1.5">{eyebrow}</div>}
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-semibold tracking-[-0.015em] text-fg">{title}</h1>
            {info && (
              <InfoTip label={`About ${title}`} side="bottom" align="start">
                {info}
              </InfoTip>
            )}
          </div>
          {description && <p className="mt-1 max-w-2xl text-sm text-fg-muted">{description}</p>}
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function PageBody({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`mx-auto w-full max-w-[1280px] p-4 sm:p-6 ${className}`}>{children}</div>;
}
