import { Info } from "lucide-react";
import type { ReactNode } from "react";

import { cn } from "@/lib/cn";
import { Popover, PopoverContent, PopoverTrigger } from "./Popover";

/** An ⓘ beside a label, a heading or a control. Clicking it opens the
 *  explanation in a small panel; a click outside or Escape closes it. The
 *  screen keeps the name of a thing and the tip says how it works.
 *
 *  `label` names the button for a screen reader and a test: "About Passive
 *  rate". Rows a click opens are not opened by a click on the tip. */
export function InfoTip({
  label,
  title,
  children,
  side = "top",
  align = "center",
  className,
}: {
  label: string;
  /** A heading inside the panel, when the label alone would not say it. */
  title?: ReactNode;
  children: ReactNode;
  side?: "top" | "right" | "bottom" | "left";
  align?: "start" | "center" | "end";
  className?: string;
}) {
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={label}
          onClick={(e) => e.stopPropagation()}
          className={cn(
            "relative inline-flex size-4 shrink-0 items-center justify-center rounded-full align-middle text-fg-subtle",
            "transition-colors duration-[var(--dur-fast)] hover:text-fg data-[state=open]:text-fg",
            "focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--ring)]",
            // A 28px target around a 14px glyph; 44px on a touch screen.
            "before:absolute before:-inset-1.5 before:content-[''] pointer-coarse:before:-inset-3.5",
            className,
          )}
        >
          <Info className="size-3.5" aria-hidden />
        </button>
      </PopoverTrigger>
      <PopoverContent
        side={side}
        align={align}
        aria-label={label}
        onClick={(e) => e.stopPropagation()}
        className="w-max max-w-[min(20rem,calc(100vw-2rem))] space-y-1.5 text-sm/[1.45] text-fg-muted"
      >
        {title && <p className="font-medium text-fg">{title}</p>}
        {children}
      </PopoverContent>
    </Popover>
  );
}
