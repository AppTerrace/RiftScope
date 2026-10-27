import { cn } from "@/lib/cn";
import { initials } from "@/lib/format";

export function Avatar({
  name,
  size = "md",
  className,
}: {
  name: string;
  size?: "sm" | "md";
  className?: string;
}) {
  return (
    <span
      aria-hidden
      className={cn(
        "inline-grid shrink-0 place-items-center rounded-[var(--radius-md)] border border-border bg-bg-subtle",
        "font-mono font-medium text-fg-muted",
        size === "sm" ? "size-5 text-[9px]" : "size-7 text-[10px]",
        className,
      )}
    >
      {initials(name || "?")}
    </span>
  );
}
