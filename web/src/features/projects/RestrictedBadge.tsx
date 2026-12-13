import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import { Lock } from "lucide-react";
import { useState } from "react";

import { Badge } from "@/components/ui";
import { cn } from "@/lib/cn";

/** Marks a project only its named members and administrators can open. What
 *  that means is in a tip on the mark itself: it opens on hover, on focus and
 *  on a tap, and Escape closes it. */
export function RestrictedBadge({ className }: { className?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <TooltipPrimitive.Root open={open} onOpenChange={setOpen}>
      <TooltipPrimitive.Trigger asChild>
        <Badge
          tone="outline"
          tabIndex={0}
          className={cn("shrink-0 cursor-default", className)}
          onClick={(ev) => {
            // In a table row that opens the project: the tap is for the tip.
            ev.stopPropagation();
            setOpen(true);
          }}
        >
          <Lock aria-hidden />
          Restricted
        </Badge>
      </TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content
          side="top"
          sideOffset={6}
          className="z-50 max-w-xs rounded-[var(--radius-sm)] bg-inverse px-2 py-1 text-xs text-inverse-fg shadow-[var(--shadow-pop)]"
        >
          Only its members and administrators can open this project.
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  );
}
