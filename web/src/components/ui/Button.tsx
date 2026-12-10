import { Slot } from "@radix-ui/react-slot";
import { forwardRef, type ButtonHTMLAttributes } from "react";

import { cn } from "@/lib/cn";
import { Spinner } from "./Spinner";

type Variant = "primary" | "secondary" | "ghost" | "danger";
type Size = "sm" | "md" | "icon" | "icon-sm";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  asChild?: boolean;
  loading?: boolean;
}

const base =
  "relative inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap font-medium " +
  "rounded-[var(--radius-md)] select-none transition-[background-color,border-color,color,box-shadow] " +
  "duration-[var(--dur-fast)] disabled:pointer-events-none disabled:opacity-45 " +
  "[&_svg]:size-3.5 [&_svg]:shrink-0";

const variants: Record<Variant, string> = {
  // The one place the signal accent is used as a fill.
  primary:
    "bg-accent text-accent-fg shadow-[inset_0_-1px_0_rgb(0_0_0/0.12)] hover:brightness-[1.04] " +
    "active:brightness-95 border border-accent-line",
  secondary:
    "bg-surface text-fg border border-border shadow-[0_1px_0_rgb(0_0_0/0.03)] " +
    "hover:border-border-strong hover:bg-surface-hover active:bg-surface-active",
  ghost: "text-fg-muted hover:bg-surface-hover hover:text-fg active:bg-surface-active",
  danger:
    "bg-surface text-danger border border-border hover:border-danger hover:bg-danger-weak " +
    "active:brightness-95",
};

const sizes: Record<Size, string> = {
  // On a touch screen (a coarse pointer) every size is a 44px target.
  sm: "h-[26px] px-2 text-xs pointer-coarse:h-11 pointer-coarse:px-3 pointer-coarse:text-sm",
  md: "h-8 px-3 text-sm pointer-coarse:h-11 pointer-coarse:px-4",
  icon: "size-8 pointer-coarse:size-11",
  "icon-sm": "size-[26px] pointer-coarse:size-11",
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant = "secondary", size = "md", asChild, loading, type, children, disabled, ...props },
  ref,
) {
  const Comp = asChild ? Slot : "button";
  return (
    <Comp
      ref={ref}
      className={cn(base, variants[variant], sizes[size], className)}
      type={asChild ? undefined : (type ?? "button")}
      disabled={asChild ? undefined : disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {asChild ? (
        children
      ) : (
        <>
          {loading && <Spinner className="text-current" />}
          {children}
        </>
      )}
    </Comp>
  );
});
