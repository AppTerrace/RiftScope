import { useQuery } from "@tanstack/react-query";
import { Crosshair, ShieldCheck } from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Pagination,
  Panel,
  SearchInput,
  Segmented,
  SortTh,
  StatusDot,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Thead,
  Tooltip,
  Tr,
} from "@/components/ui";
import { targetPath } from "@/lib/nav";
import { api } from "@/lib/api";
import { TARGET_TYPE, VERIFICATION_STATUS } from "@/lib/labels";
import type { TargetRow } from "@/lib/types_ext";
import { usePagination } from "@/lib/usePagination";
import { oneOf, useQueryState, useUrlText } from "@/lib/useQueryState";
import { useSort } from "@/lib/useSort";
import { TARGET_CELL, TargetAddress } from "./TargetAddress";
import { TargetSubtitle, TargetTypeLabel } from "./TargetTypeLabel";

const FILTERS = ["all", "actionable", "locked", "unverified"] as const;
type Filter = (typeof FILTERS)[number];

type SortKey = "target" | "type" | "project" | "verification" | "status" | "gate";
const SORT: Record<SortKey, (t: TargetRow) => string | number | null> = {
  target: (t) => t.label || t.hostname,
  type: (t) => TARGET_TYPE[t.type],
  project: (t) => t.project_name,
  verification: (t) => VERIFICATION_STATUS[t.verification_status].label,
  status: (t) => t.status,
  gate: (t) => (t.actionable ? 1 : 0),
};

const PAGE_SIZE = 25;

const isApp = (t: TargetRow) => t.type === "mobile_app";

export function TargetsPage() {
  const [params, setParams] = useQueryState({ q: "", filter: "all" });
  const filter = oneOf<Filter>(params.filter, FILTERS, "all");
  const [search, setSearch] = useUrlText(params.q, (q) => setParams({ q }));
  const query = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets") });

  // Search first, so the tabs count what each would show.
  const searched = useMemo(() => {
    const q = search.trim().toLowerCase();
    const data = query.data ?? [];
    if (!q) return data;
    return data.filter((t) =>
      [t.hostname, t.label, t.base_url, t.project_name, TARGET_TYPE[t.type]].some((v) => v.toLowerCase().includes(q)),
    );
  }, [query.data, search]);

  const counts = useMemo(
    () => ({
      all: searched.length,
      actionable: searched.filter((t) => t.actionable).length,
      // A mobile app has no gate and no ownership check: neither locked nor unverified.
      locked: searched.filter((t) => !isApp(t) && !t.actionable).length,
      unverified: searched.filter((t) => !isApp(t) && t.verification_status !== "verified").length,
    }),
    [searched],
  );

  const filtered = useMemo(
    () =>
      searched.filter((t) =>
        filter === "all"
          ? true
          : filter === "actionable"
            ? t.actionable
            : filter === "locked"
              ? !isApp(t) && !t.actionable
              : !isApp(t) && t.verification_status !== "verified",
      ),
    [searched, filter],
  );
  const { sort, toggle, sorted } = useSort(filtered, SORT, { key: "project", dir: "asc" });
  const paging = usePagination(sorted, PAGE_SIZE);
  const rows = paging.pageItems;

  return (
    <div>
      <PageHeader
        eyebrow="Assess"
        title="Targets"
        description="Every asset across your projects, with its live authorization-gate decision."
      />
      <PageBody className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-full sm:w-64">
            <SearchInput
              label="Search targets"
              placeholder="Search host, label or project"
              value={search}
              onChange={(q) => {
                setSearch(q);
                paging.setPage(1);
              }}
            />
          </div>
          <Segmented<Filter>
            label="Filter targets"
            value={filter}
            onChange={(f) => {
              setParams({ filter: f });
              paging.setPage(1);
            }}
            options={[
              { value: "all", label: "All", count: counts.all },
              { value: "actionable", label: "Actionable", count: counts.actionable },
              { value: "locked", label: "Locked", count: counts.locked },
              { value: "unverified", label: "Unverified", count: counts.unverified },
            ]}
          />
        </div>
        <Panel className="overflow-hidden">
          {query.isPending ? (
            <TableSkeleton rows={4} cols={6} />
          ) : query.isError ? (
            <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
          ) : rows.length > 0 ? (
            <>
            {/* Narrower, in this order: Project, Status, Type (then said under the
                address instead), Verification. */}
            <Table className="@max-3xl:[&_tr>*:nth-child(3)]:hidden @max-2xl:[&_tr>*:nth-child(5)]:hidden @max-xl:[&_tr>*:nth-child(2)]:hidden @max-lg:[&_tr>*:nth-child(4)]:hidden" framed={false}>
              <Thead>
                <Tr>
                  <SortTh sortKey="target" sort={sort} onSort={toggle}>Target</SortTh>
                  <SortTh sortKey="type" sort={sort} onSort={toggle}>Type</SortTh>
                  <SortTh sortKey="project" sort={sort} onSort={toggle}>Project</SortTh>
                  <SortTh sortKey="verification" sort={sort} onSort={toggle}>Verification</SortTh>
                  <SortTh sortKey="status" sort={sort} onSort={toggle}>Status</SortTh>
                  <SortTh sortKey="gate" sort={sort} onSort={toggle} className="text-right">Gate</SortTh>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((t) => {
                  const vs = VERIFICATION_STATUS[t.verification_status];
                  return (
                    <Tr key={t.id}>
                      <Td className={TARGET_CELL}>
                        <Link
                          to={targetPath(t.project_id, t.id)}
                          className="block font-mono text-xs text-fg hover:underline"
                        >
                          <TargetAddress baseUrl={t.base_url} />
                        </Link>
                        <TargetSubtitle label={t.label} type={t.type} />
                      </Td>
                      <Td>
                        <TargetTypeLabel type={t.type} />
                      </Td>
                      <Td className="whitespace-nowrap">
                        <Link to={`/projects/${t.project_id}`} className="text-fg-muted hover:text-fg">
                          {t.project_name}
                        </Link>
                      </Td>
                      <Td className="whitespace-nowrap">
                        {isApp(t) ? (
                          <span className="text-xs text-fg-subtle">Not needed</span>
                        ) : (
                          <StatusDot tone={vs.tone} label={vs.label} />
                        )}
                      </Td>
                      <Td>
                        {isApp(t) ? (
                          <span className="text-xs text-fg-subtle">—</span>
                        ) : (
                          <Badge tone={t.status === "ready" ? "accent" : "outline"} mono>
                            {t.status}
                          </Badge>
                        )}
                      </Td>
                      <Td className="text-right whitespace-nowrap">
                        {isApp(t) ? (
                          <Tooltip content={t.gate_reasons.join(" · ")}>
                            <button type="button" className="cursor-default">
                              <Badge tone="outline">static analysis</Badge>
                            </button>
                          </Tooltip>
                        ) : t.actionable ? (
                          <Badge tone="accent">
                            <ShieldCheck /> actionable
                          </Badge>
                        ) : (
                          <Tooltip content={t.gate_reasons.join(" · ") || "Locked"}>
                            <button type="button" className="cursor-default">
                              <Badge tone="outline">locked</Badge>
                            </button>
                          </Tooltip>
                        )}
                      </Td>
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
            <Pagination {...paging} />
            </>
          ) : query.data && query.data.length > 0 ? (
            <EmptyState title="No targets match" description="Try a different search or filter." />
          ) : (
            <EmptyState
              icon={Crosshair}
              title="No targets yet"
              description="Targets are registered inside a project."
              action={
                <Button asChild size="sm">
                  <Link to="/projects">Go to projects</Link>
                </Button>
              }
            />
          )}
        </Panel>
      </PageBody>
    </div>
  );
}
