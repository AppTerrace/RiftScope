import type { HTMLAttributes, TdHTMLAttributes, ThHTMLAttributes } from "react";

import { cn } from "@/lib/cn";

/** Dense data table. Wrap in a Panel or use `framed` for its own border.
 *  The wrapper is a size container: a table fits its panel by hiding its least
 *  important columns with container-query classes on the table, e.g.
 *  `@max-3xl:[&_tr>*:nth-child(5)]:hidden`, instead of scrolling sideways. */
export function Table({
  className,
  framed = true,
  ...props
}: HTMLAttributes<HTMLTableElement> & { framed?: boolean }) {
  return (
    <div
      className={cn(
        "@container overflow-x-auto",
        framed && "rounded-[var(--radius-lg)] border border-border bg-surface",
      )}
    >
      <table className={cn("w-full border-collapse text-sm", className)} {...props} />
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
      className={cn("h-11 px-3 py-2 align-middle text-fg first:pl-3.5 last:pr-3.5", className)}
      {...props}
    />
  );
}
