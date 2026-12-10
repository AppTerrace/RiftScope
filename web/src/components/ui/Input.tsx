import { forwardRef, type InputHTMLAttributes, type ReactNode } from "react";

import { cn } from "@/lib/cn";

export const inputClass =
  "h-8 w-full rounded-[var(--radius-md)] border border-border-strong bg-surface px-2.5 text-sm text-fg " +
  "placeholder:text-fg-subtle transition-[border-color,box-shadow] duration-[var(--dur-fast)] " +
  "hover:border-fg-muted focus-visible:border-fg focus-visible:outline-none " +
  "focus-visible:shadow-[0_0_0_3px_color-mix(in_srgb,var(--ring)_28%,transparent)] " +
  "disabled:cursor-not-allowed disabled:opacity-50 " +
  "aria-[invalid=true]:border-danger aria-[invalid=true]:focus-visible:shadow-[0_0_0_3px_color-mix(in_srgb,var(--danger)_25%,transparent)]";

/** A 44px target on a touch screen. Kept out of `inputClass`, which text areas
 *  share with their own height. Field text grows to 16px there in index.css. */
export const touchHeight = "pointer-coarse:h-11";

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  /** Icon or text rendered inside the left edge. */
  leading?: ReactNode;
  /** Element rendered inside the right edge (e.g. a reveal toggle or a kbd hint). */
  trailing?: ReactNode;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { className, leading, trailing, ...props },
  ref,
) {
  if (!leading && !trailing) {
    return <input ref={ref} className={cn(inputClass, touchHeight, className)} {...props} />;
  }
  return (
    <div className="relative w-full">
      {leading && (
        <span className="pointer-events-none absolute inset-y-0 left-2.5 flex items-center text-fg-subtle [&_svg]:size-3.5">
          {leading}
        </span>
      )}
      <input
        ref={ref}
        className={cn(inputClass, touchHeight, leading && "pl-8", trailing && "pr-9", className)}
        {...props}
      />
      {trailing && (
        <span className="absolute inset-y-0 right-1 flex items-center">{trailing}</span>
      )}
    </div>
  );
});
