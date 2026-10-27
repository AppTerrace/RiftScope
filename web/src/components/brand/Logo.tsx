import { cn } from "@/lib/cn";

/** The RiftScope mark: a sighting reticle with an off-axis "rift" — always on an ink tile. */
export function LogoMark({ className, size = 22 }: { className?: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      role="img"
      aria-label="RiftScope"
      className={cn("shrink-0", className)}
    >
      <rect x="0.5" y="0.5" width="23" height="23" rx="5" fill="#0c0c0d" stroke="#2a2a2f" />
      <circle cx="12" cy="12" r="6.25" fill="none" stroke="#ededef" strokeWidth="1.4" />
      <path
        d="M12 3.5v3M12 17.5v3M3.5 12h3M17.5 12h3"
        stroke="#ededef"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
      <path d="M9.4 14.6 14.6 9.4" stroke="#c8f560" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="12" cy="12" r="1.15" fill="#c8f560" />
    </svg>
  );
}

export function Wordmark({ className }: { className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-2", className)}>
      <LogoMark />
      <span className="text-[13.5px] font-semibold tracking-[-0.01em] text-fg">RiftScope</span>
    </span>
  );
}
