import * as LabelPrimitive from "@radix-ui/react-label";
import {
  cloneElement,
  forwardRef,
  isValidElement,
  type ComponentPropsWithoutRef,
  type ReactElement,
  type ReactNode,
} from "react";

import { cn } from "@/lib/cn";

export const Label = forwardRef<
  HTMLLabelElement,
  ComponentPropsWithoutRef<typeof LabelPrimitive.Root>
>(function Label({ className, ...props }, ref) {
  return (
    <LabelPrimitive.Root
      ref={ref}
      className={cn("text-xs font-medium text-fg-muted select-none", className)}
      {...props}
    />
  );
});

interface ControlProps {
  id?: string;
  children?: ReactNode;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean | "true" | "false" | "grammar" | "spelling";
}

/** Returns `node` with the element whose id is `id` given the field's ARIA
 *  attributes. The control is usually the field's own child, but may sit
 *  inside one (a select's trigger, an input in a row with a button), so this
 *  looks down through the elements written between the field's tags. */
function wireControl(node: ReactNode, id: string, messageId: string | undefined, invalid: boolean): ReactNode {
  if (Array.isArray(node)) {
    let changed = false;
    const out = node.map((child: ReactNode) => {
      const wired = wireControl(child, id, messageId, invalid);
      if (wired !== child) changed = true;
      return wired;
    });
    return changed ? out : node;
  }
  if (!isValidElement<ControlProps>(node)) return node;
  const el: ReactElement<ControlProps> = node;
  if (el.props.id === id) {
    // What the control already names is kept; a hint or error of this field
    // that it names by hand is replaced by the one on screen now.
    const own = [`${id}-hint`, `${id}-error`];
    const described = (el.props["aria-describedby"] ?? "").split(/\s+/).filter((t) => t && !own.includes(t));
    if (messageId) described.push(messageId);
    return cloneElement(el, {
      "aria-describedby": described.join(" ") || undefined,
      "aria-invalid": el.props["aria-invalid"] ?? (invalid || undefined),
    });
  }
  const inner = el.props.children;
  if (inner == null || typeof inner === "function") return el;
  const wired = wireControl(inner, id, messageId, invalid);
  if (wired === inner) return el;
  // Spread, as JSX passes them: an array given as one child would want keys.
  return Array.isArray(wired) ? cloneElement(el, undefined, ...(wired as ReactNode[])) : cloneElement(el, undefined, wired);
}

/** Label + control + optional hint/error, with the ARIA wiring done for you:
 *  the control with the field's `id` is described by the hint or error shown
 *  under it, and is marked invalid while there is an error. */
export function Field({
  id,
  label,
  hint,
  error,
  children,
  aside,
}: {
  id: string;
  label: string;
  hint?: string;
  error?: string | null;
  aside?: ReactNode;
  children: ReactNode;
}) {
  const messageId = error ? `${id}-error` : hint ? `${id}-hint` : undefined;
  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between gap-2">
        <Label htmlFor={id}>{label}</Label>
        {aside}
      </div>
      {wireControl(children, id, messageId, !!error)}
      {error ? (
        <p id={`${id}-error`} role="alert" className="text-xs text-danger">
          {error}
        </p>
      ) : hint ? (
        <p id={`${id}-hint`} className="text-xs text-fg-subtle">
          {hint}
        </p>
      ) : null}
    </div>
  );
}
