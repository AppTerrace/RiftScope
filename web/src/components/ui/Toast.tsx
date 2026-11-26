import * as ToastPrimitive from "@radix-ui/react-toast";
import { CircleAlert, CircleCheck, X } from "lucide-react";
import { useSyncExternalStore } from "react";

import { cn } from "@/lib/cn";
import { dismissToast, toastStore } from "@/lib/toast";

export function Toaster() {
  const items = useSyncExternalStore(toastStore.subscribe, toastStore.getSnapshot);
  return (
    <ToastPrimitive.Provider duration={4500} swipeDirection="right">
      {items.map((t) => (
        <ToastPrimitive.Root
          key={t.id}
          onOpenChange={(open) => !open && dismissToast(t.id)}
          className={cn(
            "flex w-[340px] items-start gap-2.5 rounded-[var(--radius-lg)] border border-border bg-surface p-3",
            "shadow-[var(--shadow-pop)] animate-[rs-slide-in_var(--dur-base)_var(--ease-out)]",
            "data-[swipe=move]:translate-x-[var(--radix-toast-swipe-move-x)]",
            "data-[state=closed]:animate-[rs-slide-out_var(--dur-fast)_var(--ease-in)_forwards]",
          )}
        >
          {t.tone === "success" && <CircleCheck className="mt-0.5 size-4 shrink-0 text-accent-text" />}
          {t.tone === "error" && <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" />}
          <div className="min-w-0 flex-1">
            <ToastPrimitive.Title className="text-sm font-medium text-fg">{t.title}</ToastPrimitive.Title>
            {t.description && (
              <ToastPrimitive.Description className="mt-0.5 text-xs text-fg-muted">
                {t.description}
              </ToastPrimitive.Description>
            )}
            {t.action && (
              <ToastPrimitive.Action altText={t.action.label} asChild>
                <a
                  href={t.action.href}
                  download={t.action.download ? "" : undefined}
                  className="mt-1.5 inline-flex text-xs font-medium text-fg underline underline-offset-2 hover:opacity-80"
                >
                  {t.action.label}
                </a>
              </ToastPrimitive.Action>
            )}
          </div>
          <ToastPrimitive.Close
            aria-label="Dismiss"
            className="rounded-[var(--radius-sm)] p-0.5 text-fg-subtle hover:bg-surface-hover hover:text-fg"
          >
            <X className="size-3.5" />
          </ToastPrimitive.Close>
        </ToastPrimitive.Root>
      ))}
      <ToastPrimitive.Viewport className="fixed right-4 bottom-[calc(var(--statusbar-h)+12px)] z-[60] flex flex-col gap-2 outline-none" />
    </ToastPrimitive.Provider>
  );
}
