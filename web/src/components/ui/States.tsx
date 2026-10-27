import type { LucideIcon } from "lucide-react";
import { CircleDashed, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";

import { cn } from "@/lib/cn";
import { Button } from "./Button";
import { Skeleton } from "./Skeleton";
import { Spinner } from "./Spinner";

function Glyph({ icon: Icon, danger }: { icon: LucideIcon; danger?: boolean }) {
  return (
    <div
      className={cn(
        "reticle grid size-10 place-items-center border border-dashed",
        danger ? "border-danger/50 text-danger" : "border-border-strong/60 text-fg-subtle",
      )}
    >
      <Icon className="size-4" aria-hidden />
    </div>
  );
}

export function EmptyState({
  icon = CircleDashed,
  title,
  description,
  action,
  className,
}: {
  icon?: LucideIcon;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center px-6 py-14 text-center", className)}>
      <Glyph icon={icon} />
      <p className="mt-4 text-sm font-medium text-fg">{title}</p>
      {description && <p className="mt-1 max-w-sm text-sm text-fg-muted">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({
  title = "Couldn't load this",
  message,
  onRetry,
  className,
}: {
  title?: string;
  message?: string;
  onRetry?: () => void;
  className?: string;
}) {
  return (
    <div role="alert" className={cn("flex flex-col items-center px-6 py-14 text-center", className)}>
      <Glyph icon={TriangleAlert} danger />
      <p className="mt-4 text-sm font-medium text-fg">{title}</p>
      {message && <p className="mt-1 max-w-sm font-mono text-xs text-fg-muted">{message}</p>}
      {onRetry && (
        <Button size="sm" className="mt-4" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function LoadingState({ label = "Loading", className }: { label?: string; className?: string }) {
  return (
    <div
      role="status"
      className={cn("flex items-center justify-center gap-2 px-6 py-14 text-sm text-fg-muted", className)}
    >
      <Spinner />
      <span className="font-mono text-xs tracking-wide uppercase">{label}</span>
    </div>
  );
}

/** Skeleton rows that keep the table's geometry while data loads. */
export function TableSkeleton({ rows = 5, cols = 4 }: { rows?: number; cols?: number }) {
  return (
    <div role="status" aria-label="Loading" className="divide-y divide-border">
      {Array.from({ length: rows }, (_, r) => (
        <div key={r} className="flex h-11 items-center gap-6 px-3.5">
          {Array.from({ length: cols }, (_, c) => (
            <Skeleton
              key={c}
              className={c === 0 ? "w-44" : c === cols - 1 ? "ml-auto w-16" : "w-24"}
            />
          ))}
        </div>
      ))}
    </div>
  );
}
