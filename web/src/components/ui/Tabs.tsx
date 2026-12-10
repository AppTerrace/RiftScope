import * as TabsPrimitive from "@radix-ui/react-tabs";
import { forwardRef, type ComponentPropsWithoutRef } from "react";

import { cn } from "@/lib/cn";

/** Sections of one page, one shown at a time. Arrow keys move between tabs. */
export const Tabs = TabsPrimitive.Root;

/** The row of tabs: a hairline with the active tab marked on it. Sits flush on
 *  the bottom edge of a page header; scrolls sideways when it does not fit. */
export const TabsList = forwardRef<HTMLDivElement, ComponentPropsWithoutRef<typeof TabsPrimitive.List>>(
  function TabsList({ className, ...props }, ref) {
    return (
      <TabsPrimitive.List
        ref={ref}
        className={cn("-mb-px flex max-w-full gap-1 overflow-x-auto [scrollbar-width:none]", className)}
        {...props}
      />
    );
  },
);

export const TabsTrigger = forwardRef<
  HTMLButtonElement,
  ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger> & {
    /** A number, or a few characters such as "19/19". */
    count?: number | string;
    /** The count as it is read out, where its characters do not say it ("19 of 19 checks done"). */
    countLabel?: string;
  }
>(function TabsTrigger({ className, children, count, countLabel, ...props }, ref) {
  return (
    <TabsPrimitive.Trigger
      ref={ref}
      className={cn(
        "inline-flex h-9 pointer-coarse:h-11 shrink-0 items-center gap-1.5 border-b-2 border-transparent px-2.5 text-sm text-fg-muted",
        "transition-colors duration-[var(--dur-fast)] hover:text-fg",
        "focus-visible:outline-none focus-visible:shadow-[inset_0_0_0_2px_color-mix(in_srgb,var(--ring)_45%,transparent)]",
        "data-[state=active]:border-fg data-[state=active]:font-medium data-[state=active]:text-fg",
        "[&_svg]:size-3.5 [&_svg]:shrink-0",
        className,
      )}
      {...props}
    >
      {children}
      {count !== undefined && " "}
      {count !== undefined && (
        <span aria-hidden={countLabel ? true : undefined} className="font-mono text-2xs text-fg-subtle tabular-nums">
          {count.toLocaleString()}
        </span>
      )}
      {count !== undefined && countLabel && <span className="sr-only">{countLabel}</span>}
    </TabsPrimitive.Trigger>
  );
});

export const TabsContent = forwardRef<HTMLDivElement, ComponentPropsWithoutRef<typeof TabsPrimitive.Content>>(
  function TabsContent({ className, ...props }, ref) {
    // The panel is a stop of the Tab key (Radix gives it tabindex 0), so it
    // shows where the focus is like any other stop.
    return (
      <TabsPrimitive.Content
        ref={ref}
        className={cn(
          "rounded-[var(--radius-sm)] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[var(--ring)]",
          className,
        )}
        {...props}
      />
    );
  },
);
