import { cn } from "@/lib/cn";

export function Skeleton({ className }: { className?: string }) {
  return (
    <span
      aria-hidden
      className={cn(
        "block h-3 rounded-[var(--radius-sm)] bg-[length:200%_100%]",
        "bg-[linear-gradient(90deg,var(--surface-active)_0%,var(--surface-hover)_50%,var(--surface-active)_100%)]",
        "animate-[rs-shimmer_1.4s_linear_infinite]",
        className,
      )}
    />
  );
}
