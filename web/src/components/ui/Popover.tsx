import * as PopoverPrimitive from "@radix-ui/react-popover";
import { forwardRef, type ComponentPropsWithoutRef } from "react";

import { cn } from "@/lib/cn";

export const Popover = PopoverPrimitive.Root;
export const PopoverTrigger = PopoverPrimitive.Trigger;

/** A floating panel that opens on a click and stays until a click outside it
 *  or Escape. Kept inside the window, 8px from its edges. */
export const PopoverContent = forwardRef<
  HTMLDivElement,
  ComponentPropsWithoutRef<typeof PopoverPrimitive.Content>
>(function PopoverContent({ className, align = "center", sideOffset = 6, collisionPadding = 8, ...props }, ref) {
  return (
    <PopoverPrimitive.Portal>
      <PopoverPrimitive.Content
        ref={ref}
        align={align}
        sideOffset={sideOffset}
        collisionPadding={collisionPadding}
        className={cn(
          "z-50 rounded-[var(--radius-lg)] border border-border bg-surface p-3 shadow-[var(--shadow-pop)] focus:outline-none",
          "animate-[rs-fade-in_var(--dur-fast)_var(--ease-out)]",
          "data-[state=closed]:animate-[rs-fade-out_var(--dur-fast)_var(--ease-in)_forwards]",
          className,
        )}
        {...props}
      />
    </PopoverPrimitive.Portal>
  );
});
