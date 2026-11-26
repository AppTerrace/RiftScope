import { Tooltip } from "@/components/ui";
import { cn } from "@/lib/cn";
import { SEVERITIES, severityColor, severityWords, total, type SeverityCountMap } from "./severity";

/** The share of each severity as one stacked bar, worst first: read at a
 *  glance beside the words, never instead of them (it is hidden from a screen
 *  reader, which reads the words). An empty bar is a plain track. */
export function SeverityBar({ counts, className }: { counts: SeverityCountMap; className?: string }) {
  const present = SEVERITIES.filter((s) => (counts[s] ?? 0) > 0);
  return (
    <span aria-hidden className={cn("flex h-1.5 w-full gap-0.5", className)}>
      {present.length === 0 ? (
        <span className="flex-1 rounded-[2px] bg-border" />
      ) : (
        present.map((s) => (
          <span
            key={s}
            className="min-w-1 rounded-[2px]"
            style={{ flexGrow: counts[s], flexBasis: 0, background: severityColor(s) }}
          />
        ))
      )}
    </span>
  );
}

/** A target's open findings in a table cell: how many, the worst two in
 *  words, and the bar; every severity in words in its tooltip and its
 *  accessible name. `empty` is what is said when none is open. */
export function OpenFindingsCell({
  counts,
  empty = "None open",
  className,
}: {
  counts: SeverityCountMap;
  empty?: string;
  className?: string;
}) {
  const n = total(counts);
  const all = n === 0 ? empty : `${n.toLocaleString()} open: ${severityWords(counts)}`;
  return (
    <Tooltip content={all}>
      <span role="img" aria-label={all} className={cn("block w-40 max-w-full", className)}>
        <span className={cn("block truncate text-xs", n === 0 ? "text-fg-subtle" : "font-medium text-fg")}>
          {n === 0 ? empty : `${n.toLocaleString()} open · ${severityWords(counts, 2)}`}
        </span>
        <SeverityBar counts={counts} className="mt-1" />
      </span>
    </Tooltip>
  );
}
