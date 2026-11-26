/* Form controls the findings' dialogs share: a text box of several lines,
   and one choice among a few written out in full. */
import { forwardRef, type ReactNode, type TextareaHTMLAttributes } from "react";

import { inputClass } from "@/components/ui";
import { cn } from "@/lib/cn";

/** A multi-line text field that looks like the app's inputs. */
export const TextArea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function TextArea({ className, rows = 3, ...props }, ref) {
    return (
      <textarea
        ref={ref}
        rows={rows}
        className={cn(inputClass, "h-auto min-h-[4.5rem] resize-y py-1.5 leading-5", className)}
        {...props}
      />
    );
  },
);

/** One of a few choices, each a sentence: a radio button and its words. */
export function Choice({
  name,
  checked,
  onSelect,
  disabled,
  children,
  aside,
}: {
  name: string;
  checked: boolean;
  onSelect: () => void;
  disabled?: boolean;
  children: ReactNode;
  /** A few words after the choice: "Lead or Admin". */
  aside?: ReactNode;
}) {
  return (
    <label
      className={cn(
        "flex cursor-pointer items-start gap-2 rounded-[var(--radius-md)] px-1 py-1 text-sm text-fg",
        disabled && "cursor-not-allowed text-fg-subtle",
      )}
    >
      <input
        type="radio"
        name={name}
        checked={checked}
        disabled={disabled}
        onChange={onSelect}
        className="mt-0.5 size-3.5 shrink-0 accent-[var(--accent-line)]"
      />
      <span className="min-w-0">
        {children}
        {aside && <span className="text-fg-subtle"> · {aside}</span>}
      </span>
    </label>
  );
}
