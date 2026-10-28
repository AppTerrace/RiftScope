import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import type { HTMLAttributes, ReactNode, TdHTMLAttributes, ThHTMLAttributes } from "react";

import { cn } from "@/lib/cn";
import type { SortState } from "@/lib/useSort";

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

/** A header cell that sorts its column (see useSort). Click toggles direction. */
export function SortTh<K extends string>({
  sortKey,
  sort,
  onSort,
  children,
  className,
}: {
  sortKey: K;
  sort: SortState<K>;
  onSort: (key: K) => void;
  children: ReactNode;
  className?: string;
}) {
  const active = sort.key === sortKey;
  const Icon = !active ? ChevronsUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <Th
      className={className}
      aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className={cn(
          "-mx-1 inline-flex items-center gap-1 rounded-[var(--radius-sm)] px-1 uppercase",
          "hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--ring)]",
          active && "text-fg",
        )}
      >
        {children}
        <Icon aria-hidden className={cn("size-3", !active && "opacity-40")} />
      </button>
    </Th>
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
