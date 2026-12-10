import { useState } from "react";
import { Link } from "react-router-dom";

import { InfoTip, SeverityBadge } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { AppearedKind, ScanAppeared, ScanFindingBrief, ScanSummary } from "@/lib/types_scans";
import { fullDate } from "./scanWords";

const GROUPS: {
  key: "new" | "reopened" | "no_longer_observed";
  label: string;
  hint: string;
  tone?: "danger";
}[] = [
  { key: "new", label: "New", hint: "Reported for the first time by this run" },
  { key: "reopened", label: "Reopened", hint: "Closed as fixed, and seen again by this run", tone: "danger" },
  {
    key: "no_longer_observed",
    label: "No longer observed",
    hint: "Reported by the previous run; this run looked and did not see them",
  },
];

/** The counts and lists a change summary carries, whatever produced it. */
export type ChangeSummary = Pick<ScanSummary, "counts" | "new" | "reopened" | "no_longer_observed">;

/** What this run changed against the target's previous completed scan: new
 *  findings, regressions, and findings it looked for and no longer saw.
 *
 *  The APK analysis shows the same summary against the previous build of an
 *  app; it passes `since` (the caption) and `notCheckedWhy` in its own words. */
export function ScanChangeSummary({
  summary,
  since,
  notCheckedWhy = "outside what this run looked at (a narrower profile, selection or scope)",
  previous = "scan",
}: {
  summary: ScanSummary | ChangeSummary;
  /** The caption on the right of the header; defaults to the scan wording. */
  since?: string;
  notCheckedWhy?: string;
  /** What the thing compared against is called. */
  previous?: string;
}) {
  const [openGroup, setOpenGroup] = useState<(typeof GROUPS)[number]["key"] | null>(null);
  const { counts } = summary;
  const scan = "previous_scan_id" in summary ? summary : null;
  const first = scan !== null && scan.previous_scan_id === null;
  const nothing = counts.new + counts.reopened + counts.no_longer_observed === 0;
  const shown: ScanFindingBrief[] = openGroup ? summary[openGroup] : [];
  const caption =
    since ??
    (first
      ? "First completed scan of this target — everything it found is new"
      : `Since the previous completed scan${
          scan?.previous_finished_at ? ` (${fullDate(scan.previous_finished_at)})` : ""
        }`);

  return (
    <section aria-label="What changed" className="rounded-[var(--radius-md)] border border-border">
      <header className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border px-3 py-2">
        <span className="label-mono">What changed</span>
        <span className="text-xs text-fg-muted">{caption}</span>
      </header>
      <div className="grid grid-cols-3 gap-px bg-border">
        {GROUPS.map((g) => {
          const n = counts[g.key];
          const active = openGroup === g.key;
          return (
            <button
              key={g.key}
              type="button"
              disabled={n === 0}
              aria-expanded={n > 0 ? active : undefined}
              title={g.hint}
              onClick={() => setOpenGroup(active ? null : g.key)}
              className={cn(
                "bg-surface px-3 py-2.5 text-left",
                n > 0 && "hover:bg-surface-hover",
                active && "bg-bg-subtle",
              )}
            >
              <div
                className={cn(
                  "text-xl font-medium tabular-nums",
                  n === 0 ? "text-fg-subtle" : g.tone === "danger" ? "text-danger" : "text-fg",
                )}
              >
                {n}
              </div>
              <div className="label-mono mt-0.5">{g.label}</div>
            </button>
          );
        })}
      </div>
      {shown.length > 0 && (
        <ul className="divide-y divide-border border-t border-border">
          {shown.map((f) => (
            <li key={f.id}>
              {/* A finding opens on its own page, never as a dialog over the scan. */}
              <Link
                to={`/findings/${f.id}`}
                className="flex w-full items-start gap-2.5 px-3 py-2 text-left hover:bg-bg-subtle"
              >
                <SeverityBadge severity={f.severity} />
                <span className="min-w-0">
                  <span className="block text-sm text-fg">{f.title}</span>
                  <span className="block truncate font-mono text-xs text-fg-subtle">
                    {[f.cwe, f.endpoint].filter(Boolean).join(" · ")}
                  </span>
                </span>
              </Link>
            </li>
          ))}
          {openGroup && counts[openGroup] > shown.length && (
            <li className="px-3 py-1.5 text-xs text-fg-subtle">
              and {counts[openGroup] - shown.length} more — see the target's findings.
            </li>
          )}
        </ul>
      )}
      {scan?.appeared && <NewOnTarget appeared={scan.appeared} />}
      <p className="border-t border-border px-3 py-2 text-xs text-fg-muted">
        {nothing && !first ? "Nothing changed: " : ""}
        {counts.unchanged} seen again unchanged.
        {counts.not_checked > 0 &&
          ` ${counts.not_checked} from the previous ${previous} ${
            counts.not_checked === 1 ? "was" : "were"
          } ${notCheckedWhy}, so ${
            counts.not_checked === 1 ? "it is" : "they are"
          } not counted as gone.`}
      </p>
    </section>
  );
}

const KINDS: { key: AppearedKind; one: string; many: string }[] = [
  { key: "hosts", one: "host", many: "hosts" },
  { key: "ports", one: "open port", many: "open ports" },
  { key: "functions", one: "API function", many: "API functions" },
];

/** What the run saw that the target's earlier scans had not: a count for each
 *  kind, and the names of one kind when its count is opened. Shown only when
 *  something appeared. */
export function NewOnTarget({ appeared, pad = "px-3" }: { appeared: ScanAppeared; pad?: string }) {
  const [open, setOpen] = useState<AppearedKind | null>(null);
  const total = KINDS.reduce((n, k) => n + (appeared.counts[k.key] ?? 0), 0);
  if (total === 0) return null;
  const names = open ? appeared[open] : [];
  const left = open ? appeared.counts[open] - names.length : 0;
  return (
    <div className="border-t border-border">
      <div className={cn("flex flex-wrap items-center gap-x-3 gap-y-1.5 py-2", pad)}>
        <span className="label-mono inline-flex items-center gap-1">
          New on the target
          <InfoTip label="About New on the target">
            Hosts, open ports and API functions this run saw and the target&rsquo;s last{" "}
            {appeared.compared_scans === 1 ? "completed scan" : `${appeared.compared_scans} completed scans`}{" "}
            had not, retests left out. Read from what each run kept; nothing was sent to the target for it. A
            kind no earlier run looked for is not compared.
          </InfoTip>
        </span>
        {KINDS.map((k) => {
          const n = appeared.counts[k.key] ?? 0;
          if (appeared.not_compared.includes(k.key)) {
            return (
              <span key={k.key} className="text-xs text-fg-subtle">
                {k.many}: not compared
              </span>
            );
          }
          const active = open === k.key;
          return (
            <button
              key={k.key}
              type="button"
              disabled={n === 0}
              aria-expanded={n > 0 ? active : undefined}
              onClick={() => setOpen(active ? null : k.key)}
              className={cn(
                "rounded-[var(--radius-sm)] px-1.5 py-0.5 text-xs tabular-nums",
                n === 0 ? "text-fg-subtle" : "text-fg hover:bg-surface-hover",
                active && "bg-bg-subtle",
              )}
            >
              {n} {n === 1 ? k.one : k.many}
            </button>
          );
        })}
      </div>
      {names.length > 0 && (
        <ul aria-label={`New ${KINDS.find((k) => k.key === open)?.many}`} className={cn("border-t border-border py-2", pad)}>
          {names.map((name) => (
            <li key={name} className="truncate font-mono text-xs text-fg-muted">
              {name}
            </li>
          ))}
          {left > 0 && <li className="pt-1 text-xs text-fg-subtle">and {left} more — see the target&rsquo;s map.</li>}
        </ul>
      )}
    </div>
  );
}
