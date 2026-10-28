import * as DialogPrimitive from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { forwardRef, type ComponentPropsWithoutRef, type ReactNode } from "react";

import { cn } from "@/lib/cn";

export const Dialog = DialogPrimitive.Root;
export const DialogTrigger = DialogPrimitive.Trigger;
export const DialogClose = DialogPrimitive.Close;

export const DialogContent = forwardRef<
  HTMLDivElement,
  ComponentPropsWithoutRef<typeof DialogPrimitive.Content> & {
    title: string;
    description?: ReactNode;
    footer?: ReactNode;
  }
>(function DialogContent({ className, children, title, description, footer, ...props }, ref) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-[var(--overlay)] animate-[rs-fade-in_var(--dur-base)_var(--ease-out)] data-[state=closed]:animate-[rs-fade-out_var(--dur-fast)_var(--ease-in)_forwards]" />
      <DialogPrimitive.Content
        ref={ref}
        className={cn(
          "fixed top-1/2 left-1/2 z-50 w-[calc(100vw-2rem)] max-w-[440px] -translate-x-1/2 -translate-y-1/2",
          // Never taller than the viewport: header and footer stay put, the body scrolls.
          "flex max-h-[calc(100dvh-2rem)] flex-col",
          "rounded-[var(--radius-lg)] border border-border bg-surface shadow-[var(--shadow-pop)]",
          "animate-[rs-pop-in_var(--dur-base)_var(--ease-out)] focus:outline-none",
          "data-[state=closed]:animate-[rs-pop-out_var(--dur-fast)_var(--ease-in)_forwards]",
          className,
        )}
        {...props}
      >
        <div className="shrink-0 px-4 pt-4 pr-12 pb-3">
          <div className="min-w-0">
            <DialogPrimitive.Title className="text-base font-medium text-fg">{title}</DialogPrimitive.Title>
            {description ? (
              <DialogPrimitive.Description className="mt-1 text-sm text-fg-muted">
                {description}
              </DialogPrimitive.Description>
            ) : (
              <DialogPrimitive.Description className="sr-only">{title}</DialogPrimitive.Description>
            )}
          </div>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 pt-1 pb-4">{children}</div>
        {footer && (
          <div className="flex shrink-0 items-center justify-end gap-2 border-t border-border bg-bg-subtle px-4 py-2.5 rounded-b-[var(--radius-lg)]">
            {footer}
          </div>
        )}
        {/* Last in DOM order so initial focus lands on the first field, not on Close. */}
        <DialogPrimitive.Close
          className="absolute top-3 right-3 rounded-[var(--radius-sm)] p-1 text-fg-subtle hover:bg-surface-hover hover:text-fg"
          aria-label="Close"
        >
          <X className="size-4" />
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  );
});
