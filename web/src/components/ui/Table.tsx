import type { HTMLAttributes, TdHTMLAttributes, ThHTMLAttributes } from "react";

import { cn } from "@/lib/cn";

/** Dense data table. Wrap in a Panel or use `framed` for its own border. */
export function Table({
  className,
  framed = true,
  minWidth = "40rem",
  style,
  ...props
}: HTMLAttributes<HTMLTableElement> & { framed?: boolean; minWidth?: string }) {
  return (
    <div
      className={cn(
        "overflow-x-auto",
        framed && "rounded-[var(--radius-lg)] border border-border bg-surface",
      )}
    >
      {/* A floor width: on a phone the table scrolls sideways instead of crushing its columns. */}
      <table className={cn("w-full border-collapse text-sm", className)} style={{ minWidth, ...style }} {...props} />
    </div>
  );
}

export function Thead(props: HTMLAttributes<HTMLTableSectionElement>) {
  return <thead {...props} />;
}

export function Tbody(props: HTMLAttributes<HTMLTableSectionElement>) {
  return <tbody {...props} />;
}

export function Tr({ className, ...props }: HTMLAttributes<HTMLTableRowElement>) {
  return (
    <tr
      className={cn(
        "group border-b border-border last:border-0 transition-colors duration-[var(--dur-fast)]",
        "[tbody_&]:hover:bg-surface-hover",
        className,
      )}
      {...props}
    />
  );
}

export function Th({ className, ...props }: ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <th
      scope="col"
      className={cn(
        "label-mono h-8 bg-bg-subtle px-3 text-left font-medium whitespace-nowrap first:pl-3.5 last:pr-3.5",
        className,
      )}
      {...props}
    />
  );
}

export function Td({ className, ...props }: TdHTMLAttributes<HTMLTableCellElement>) {
  return (
    <td
      className={cn("h-11 px-3 align-middle text-fg first:pl-3.5 last:pr-3.5", className)}
      {...props}
    />
  );
}
