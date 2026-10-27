import { forwardRef, type InputHTMLAttributes } from "react";

import { cn } from "@/lib/cn";

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  function Input({ className, ...props }, ref) {
    return (
      <input
        ref={ref}
        className={cn(
          "h-9 w-full rounded-[var(--radius-md)] border border-border bg-surface px-3 text-sm text-fg",
          "placeholder:text-fg-subtle transition-colors",
          "hover:border-border-strong focus-visible:border-accent focus-visible:outline-2",
          "focus-visible:outline-[var(--ring)] focus-visible:outline-offset-1",
          "disabled:cursor-not-allowed disabled:opacity-50 aria-[invalid=true]:border-danger",
          className,
        )}
        {...props}
      />
    );
  },
);
