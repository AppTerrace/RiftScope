import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  EmptyState,
  ErrorState,
  SeverityBadge,
  SortTh,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { targetPath } from "@/lib/nav";
import { dateTime, isNetworkFinding } from "@/lib/format";
import { CONFIDENCE, FINDING_STATUS, PRIORITY } from "@/lib/labels";
import type { FindingRow } from "@/lib/types";
import type { SortState } from "@/lib/useSort";
import { FindingDetailDialog } from "./FindingDetailDialog";
import type { FindingSortKey } from "./findingSort";


export function FindingsTable({
  rows,
  isPending,
  isError,
  error,
  onRetry,
  showHost = true,
  emptyTitle = "No findings",
  emptyDescription = "Run a scan on a verified, ready target to surface findings.",
  emptyAction,
  sort,
  onSort,
  onOpen,
}: {
  rows: FindingRow[] | undefined;
  isPending: boolean;
  isError: boolean;
  error?: unknown;
  onRetry?: () => void;
  showHost?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: ReactNode;
  /** With both, the headers sort; the caller passes rows already sorted. */
  sort?: SortState<FindingSortKey>;
  onSort?: (key: FindingSortKey) => void;
  /** Take over opening a finding (e.g. to put it in the URL). The caller then
   *  renders the detail dialog; without this the table opens its own. */
  onOpen?: (id: string) => void;
}) {
  const [openId, setOpenId] = useState<string | null>(null);
  const open = onOpen ?? setOpenId;
  // A client viewer reads findings but not targets: for them the hostname is
  // text, not a link to a page that would send them back to the overview.
  const linkTarget = useAuth().can("targets:read");
  const head = (key: FindingSortKey, label: string, className?: string) =>
    sort && onSort ? (
      <SortTh sortKey={key} sort={sort} onSort={onSort} className={className}>
        {label}
      </SortTh>
    ) : (
      <Th className={className}>{label}</Th>
    );

  // The dialog is rendered in every state, at the same place in the tree:
  // triaging the only row of a filtered list empties the table, and the open
  // dialog has to outlive that.
  const dialog = !onOpen && (
    <FindingDetailDialog findingId={openId} open={!!openId} onOpenChange={(o) => !o && setOpenId(null)} />
  );
  const withDialog = (body: ReactNode) => (
    <>
      {body}
      {dialog}
    </>
  );

  if (isPending) return withDialog(<TableSkeleton rows={5} cols={showHost ? 5 : 4} />);
  if (isError) return withDialog(<ErrorState message={(error as Error)?.message} onRetry={onRetry} />);
  if (!rows || rows.length === 0)
    return withDialog(<EmptyState title={emptyTitle} description={emptyDescription} action={emptyAction} />);

  return (
    <>
      <Table
        framed={false}
        className={
          showHost
            ? "@max-4xl:[&_tr>*:nth-child(7)]:hidden @max-3xl:[&_tr>*:nth-child(4)]:hidden @max-2xl:[&_tr>*:nth-child(1)]:hidden @max-xl:[&_tr>*:nth-child(5)]:hidden @max-lg:[&_tr>*:nth-child(6)]:hidden"
            : "@max-3xl:[&_tr>*:nth-child(6)]:hidden @max-2xl:[&_tr>*:nth-child(1)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(5)]:hidden"
        }
      >
        <Thead>
          <Tr>
            {head("prio", "Prio", "w-14")}
            {head("severity", "Severity", "w-24")}
            {head("finding", "Finding")}
            {showHost && head("host", "Target")}
            {head("cvss", "CVSS 4.0")}
            {head("status", "Status")}
            {head("seen", "Seen", "text-right")}
          </Tr>
        </Thead>
        <Tbody>
          {rows.map((f) => (
            <Tr
              key={f.id}
              className="cursor-pointer focus-visible:bg-surface-hover focus-visible:outline-none focus-visible:shadow-[inset_2px_0_0_var(--ring)]"
              tabIndex={0}
              aria-label={`Open finding: ${f.title}`}
              onClick={() => open(f.id)}
              onKeyDown={(e) => {
                if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) {
                  e.preventDefault();
                  open(f.id);
                }
              }}
            >
              <Td>
                {f.priority ? (
                  <Badge tone={PRIORITY[f.priority].tone === "danger" ? "danger" : "outline"} mono>
                    {PRIORITY[f.priority].label}
                  </Badge>
                ) : (
                  <span className="text-fg-subtle">—</span>
                )}
              </Td>
              <Td>
                <SeverityBadge severity={f.severity} />
              </Td>
              <Td>
                <div className="flex items-center gap-1.5">
                  <span className="font-medium text-fg">{f.title}</span>
                  {f.is_manual && <Badge tone="outline" mono>manual</Badge>}
                  {f.lead && (
                    <Badge
                      tone="outline"
                      mono
                      title="Reported by an engine that was not sure, and not yet looked at. Reports list it apart from the findings until someone confirms it."
                    >
                      lead
                    </Badge>
                  )}
                  {f.latest_run === "no_longer_observed" &&
                    (f.engine === "apk" ? (
                      <Badge tone="outline" mono title="The latest analysed build of this app did not report it">
                        earlier build
                      </Badge>
                    ) : (
                      <Badge tone="outline" mono title="The latest scan of this target did not report it">
                        earlier scan
                      </Badge>
                    ))}
                  {f.latest_run === "not_checked" && (
                    <Badge
                      tone="outline"
                      mono
                      title={
                        f.engine === "apk"
                          ? "Not reported by the latest analysed build, whose check for it did not run in full or only read chosen code. Not taken as fixed."
                          : "Not reported by the latest scan of this target, which did not look for it (a narrower or partial run). Not taken as fixed."
                      }
                    >
                      not re-checked
                    </Badge>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-x-1.5 text-xs text-fg-subtle">
                  <span className="font-mono whitespace-nowrap">{f.cwe}</span>
                  {f.cve && <span className="font-mono whitespace-nowrap">· {f.cve}</span>}
                  {f.endpoint && (
                    <span className="min-w-0 font-mono [overflow-wrap:anywhere]">
                      · {f.endpoint}
                      {/* An APK finding's param is the rule it came from, and a network
                          finding's the port it is about: neither is a query parameter. */}
                      {f.param && f.param !== f.cve && f.engine !== "apk" && !isNetworkFinding(f) && `?${f.param}`}
                    </span>
                  )}
                  <span>· {CONFIDENCE[f.confidence]} confidence</span>
                </div>
              </Td>
              {showHost && (
                <Td>
                  {linkTarget ? (
                    <Link
                      to={targetPath(f.project_id, f.target_id)}
                      className="font-mono text-xs text-fg-muted hover:text-fg hover:underline"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {f.target_hostname}
                    </Link>
                  ) : (
                    <span className="font-mono text-xs text-fg-muted">{f.target_hostname}</span>
                  )}
                </Td>
              )}
              <Td className="font-mono text-xs tabular-nums text-fg">
                <span className="inline-flex items-center gap-1">
                  {f.cvss4_score > 0 ? f.cvss4_score.toFixed(1) : "—"}
                  <span
                    aria-hidden
                    title={f.severity_confirmed ? "Human-confirmed" : "Engine proposed"}
                    className={`size-1.5 rounded-full ${f.severity_confirmed ? "bg-accent-line" : "border border-fg-subtle"}`}
                  />
                </span>
              </Td>
              <Td>
                <Badge tone={FINDING_STATUS[f.status].tone === "accent" ? "accent" : FINDING_STATUS[f.status].tone === "danger" ? "danger" : "outline"} mono>
                  {FINDING_STATUS[f.status].label}
                </Badge>
              </Td>
              <Td className="text-right font-mono text-xs whitespace-nowrap text-fg-muted tabular-nums">
                {dateTime(f.last_seen_at)}
              </Td>
            </Tr>
          ))}
        </Tbody>
      </Table>
      {dialog}
    </>
  );
}
