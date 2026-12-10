import * as SelectPrimitive from "@radix-ui/react-select";
import { Check, ChevronsUpDown } from "lucide-react";
import { forwardRef, type ComponentPropsWithoutRef } from "react";

import { cn } from "@/lib/cn";

export const Select = SelectPrimitive.Root;
export const SelectValue = SelectPrimitive.Value;

/** The button that opens a select. It fills its line unless `className`
 *  gives it a width (`w-40`, `w-auto min-w-44`, `w-full @2xl:w-56`): the
 *  default is the `.select-trigger` rule, which any width utility outranks. */
export const SelectTrigger = forwardRef<
  HTMLButtonElement,
  ComponentPropsWithoutRef<typeof SelectPrimitive.Trigger> & { bare?: boolean }
>(function SelectTrigger({ className, children, bare, ...props }, ref) {
  return (
    <SelectPrimitive.Trigger
      ref={ref}
      className={cn(
        "select-trigger inline-flex h-8 pointer-coarse:h-11 items-center justify-between gap-2 rounded-[var(--radius-md)] px-2.5 text-sm text-fg",
        "transition-[border-color,background-color] duration-[var(--dur-fast)] data-[placeholder]:text-fg-subtle",
        "disabled:opacity-50 [&>span]:truncate",
        bare
          ? "border border-transparent hover:border-border hover:bg-surface data-[state=open]:border-border-strong"
          : "border border-border-strong bg-surface hover:border-fg-muted data-[state=open]:border-fg",
        className,
      )}
      {...props}
    >
      {children}
      <SelectPrimitive.Icon
        className={cn(
          bare &&
            "opacity-0 transition-opacity group-focus-within:opacity-100 group-hover:opacity-100 [[data-state=open]>&]:opacity-100",
        )}
      >
        <ChevronsUpDown className="size-3.5 text-fg-subtle" />
      </SelectPrimitive.Icon>
    </SelectPrimitive.Trigger>
  );
});

export function SelectContent({
  children,
  className,
  ...props
}: ComponentPropsWithoutRef<typeof SelectPrimitive.Content>) {
  return (
    <SelectPrimitive.Portal>
      <SelectPrimitive.Content
        position="popper"
        sideOffset={4}
        className={cn(
          "z-50 max-h-[var(--radix-select-content-available-height)] min-w-[var(--radix-select-trigger-width)] max-w-[max(var(--radix-select-trigger-width),24rem)] overflow-hidden",
          "rounded-[var(--radius-lg)] border border-border bg-surface shadow-[var(--shadow-pop)]",
          "animate-[rs-drop-in_var(--dur-base)_var(--ease-out)]",
          "data-[state=closed]:animate-[rs-drop-out_var(--dur-fast)_var(--ease-in)_forwards]",
          className,
        )}
        {...props}
      >
        <SelectPrimitive.Viewport className="p-1">{children}</SelectPrimitive.Viewport>
      </SelectPrimitive.Content>
    </SelectPrimitive.Portal>
  );
}

export const SelectItem = forwardRef<
  HTMLDivElement,
  ComponentPropsWithoutRef<typeof SelectPrimitive.Item> & { hint?: string }
>(function SelectItem({ className, children, hint, ...props }, ref) {
  return (
    <SelectPrimitive.Item
      ref={ref}
      className={cn(
        "relative flex cursor-default flex-col justify-center rounded-[var(--radius-sm)] py-1.5 pr-8 pl-2 pointer-coarse:min-h-11",
        "text-sm text-fg outline-none select-none data-[highlighted]:bg-surface-hover",
        "data-[disabled]:pointer-events-none data-[disabled]:text-fg-subtle",
        className,
      )}
      {...props}
    >
      <SelectPrimitive.ItemText>{children}</SelectPrimitive.ItemText>
      {/* A long hint is cut at two lines; all of it on hover. */}
      {hint && (
        <span className="line-clamp-2 text-xs text-fg-subtle" title={hint}>
          {hint}
        </span>
      )}
      <span className="absolute top-1/2 right-2 inline-flex -translate-y-1/2">
        <SelectPrimitive.ItemIndicator>
          <Check className="size-3.5 text-fg" />
        </SelectPrimitive.ItemIndicator>
      </span>
    </SelectPrimitive.Item>
  );
});

export function SelectSeparator() {
  return <SelectPrimitive.Separator className="-mx-1 my-1 h-px bg-border" />;
}
