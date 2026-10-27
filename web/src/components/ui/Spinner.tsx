import { cn } from "@/lib/cn";

/** A 12-tick dial rather than the generic ring — reads as an instrument. */
export function Spinner({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 16 16"
      className={cn("size-3.5 animate-spin text-fg-subtle [animation-duration:900ms]", className)}
      aria-hidden
    >
      {Array.from({ length: 12 }, (_, i) => (
        <line
          key={i}
          x1="8"
          y1="1.5"
          x2="8"
          y2="4.5"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinecap="round"
          opacity={0.15 + (i / 12) * 0.85}
          transform={`rotate(${i * 30} 8 8)`}
        />
      ))}
    </svg>
  );
}
