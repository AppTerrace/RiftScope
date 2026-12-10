import * as SwitchPrimitive from "@radix-ui/react-switch";
import { forwardRef, type ComponentPropsWithoutRef } from "react";

import { cn } from "@/lib/cn";

export const Switch = forwardRef<
  HTMLButtonElement,
  ComponentPropsWithoutRef<typeof SwitchPrimitive.Root>
>(function Switch({ className, ...props }, ref) {
  return (
    <SwitchPrimitive.Root
      ref={ref}
      className={cn(
        // On a touch screen the switch keeps its size inside a 44px target.
        "relative pointer-coarse:after:absolute pointer-coarse:after:-inset-x-[7px] pointer-coarse:after:-inset-y-[13px] pointer-coarse:after:content-['']",
        "peer inline-flex h-[18px] w-[30px] shrink-0 cursor-pointer items-center rounded-full border p-px",
        "border-border-strong bg-surface-active transition-colors duration-[var(--dur-base)]",
        "data-[state=checked]:border-accent-line data-[state=checked]:bg-accent",
        "disabled:cursor-not-allowed disabled:opacity-45",
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        className={cn(
          "pointer-events-none block size-3.5 rounded-full bg-fg-muted shadow-sm transition-transform duration-[var(--dur-base)] ease-[var(--ease-out)]",
          "data-[state=checked]:translate-x-3 data-[state=checked]:bg-accent-fg",
        )}
      />
    </SwitchPrimitive.Root>
  );
});
