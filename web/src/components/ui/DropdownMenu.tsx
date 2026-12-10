import * as Menu from "@radix-ui/react-dropdown-menu";
import { Check } from "lucide-react";
import { forwardRef, type ComponentPropsWithoutRef, type ReactNode } from "react";

import { cn } from "@/lib/cn";

export const DropdownMenu = Menu.Root;
export const DropdownMenuTrigger = Menu.Trigger;
export const DropdownMenuRadioGroup = Menu.RadioGroup;

const itemClass =
  "relative flex h-7 pointer-coarse:h-11 cursor-default items-center gap-2 rounded-[var(--radius-sm)] px-2 text-sm " +
  "outline-none select-none data-[highlighted]:bg-surface-hover data-[disabled]:opacity-45 " +
  "[&_svg]:size-3.5 [&_svg]:text-fg-subtle";

export function DropdownMenuContent({
  className,
  align = "end",
  ...props
}: ComponentPropsWithoutRef<typeof Menu.Content>) {
  return (
    <Menu.Portal>
      <Menu.Content
        align={align}
        sideOffset={6}
        className={cn(
          "z-50 min-w-48 rounded-[var(--radius-lg)] border border-border bg-surface p-1 shadow-[var(--shadow-pop)]",
          "animate-[rs-drop-in_var(--dur-base)_var(--ease-out)]",
          "data-[state=closed]:animate-[rs-drop-out_var(--dur-fast)_var(--ease-in)_forwards]",
          className,
        )}
        {...props}
      />
    </Menu.Portal>
  );
}

export const DropdownMenuItem = forwardRef<
  HTMLDivElement,
  ComponentPropsWithoutRef<typeof Menu.Item> & { shortcut?: ReactNode; destructive?: boolean }
>(function DropdownMenuItem({ className, children, shortcut, destructive, ...props }, ref) {
  return (
    <Menu.Item
      ref={ref}
      className={cn(itemClass, destructive ? "text-danger [&_svg]:!text-danger data-[highlighted]:bg-danger-weak" : "text-fg", className)}
      {...props}
    >
      {children}
      {shortcut && <span className="ml-auto pl-4">{shortcut}</span>}
    </Menu.Item>
  );
});

export function DropdownMenuRadioItem({
  className,
  children,
  ...props
}: ComponentPropsWithoutRef<typeof Menu.RadioItem>) {
  return (
    <Menu.RadioItem className={cn(itemClass, "pr-7 text-fg", className)} {...props}>
      {children}
      <Menu.ItemIndicator className="absolute right-2 inline-flex">
        <Check className="!text-fg" />
      </Menu.ItemIndicator>
    </Menu.RadioItem>
  );
}

export function DropdownMenuLabel({ className, ...props }: ComponentPropsWithoutRef<typeof Menu.Label>) {
  return <Menu.Label className={cn("label-mono px-2 pt-1.5 pb-1", className)} {...props} />;
}

export function DropdownMenuSeparator() {
  return <Menu.Separator className="-mx-1 my-1 h-px bg-border" />;
}
