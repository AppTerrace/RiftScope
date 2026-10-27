import type { ReactNode } from "react";

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  children,
}: {
  eyebrow?: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="border-b border-border bg-surface px-6 pt-5">
      <div className="flex items-end justify-between gap-6 pb-4">
        <div className="min-w-0">
          {eyebrow && <div className="label-mono mb-1.5">{eyebrow}</div>}
          <h1 className="text-xl font-semibold tracking-[-0.015em] text-fg">{title}</h1>
          {description && <p className="mt-1 max-w-2xl text-sm text-fg-muted">{description}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function PageBody({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`mx-auto w-full max-w-[1280px] p-6 ${className}`}>{children}</div>;
}
