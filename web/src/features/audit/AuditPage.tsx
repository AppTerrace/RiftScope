import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { CircleCheck, ScrollText, Search, ShieldAlert, ShieldCheck, SlidersHorizontal, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Avatar,
  Badge,
  Button,
  CopyField,
  EmptyState,
  ErrorState,
  InfoTip,
  Input,
  Kbd,
  Label,
  Pagination,
  Panel,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Spinner,
  Switch,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tooltip,
  Tr,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { api } from "@/lib/api";
import { useSearchHotkey } from "@/lib/useSearchHotkey";
import { cn } from "@/lib/cn";
import { absoluteTime, dayTime } from "@/lib/format";
import { auditActionLabel, auditEntityLabel } from "@/lib/labels";
import type { AuditCheckpoints, AuditFacets, AuditVerification, NamedAuditEntry, NamedAuditPage } from "@/lib/types";
import { DetailLine, Pieces, SentenceView } from "./AuditSentence";
import { actorLabel } from "./actor";
import { auditDetails, auditSentence, type Piece } from "./describe";

const PAGE_SIZES = [25, 50, 100, 200] as const;
const DEFAULT_PAGE_SIZE = 50;
const PAGE_SIZE_KEY = "rs.audit.pageSize";
const SHOW_FILTERS_KEY = "rs.audit.showFilters";
const SEARCH_DEBOUNCE_MS = 300;

/** Select items can't carry an empty value, so "no filter" and the system actor get sentinels. */
const ANY = "any";
const SYSTEM = "system";

const PERIODS = {
  any: { label: "Any time", hours: 0 },
  "24h": { label: "Last 24 hours", hours: 24 },
  "7d": { label: "Last 7 days", hours: 24 * 7 },
  "30d": { label: "Last 30 days", hours: 24 * 30 },
  "90d": { label: "Last 90 days", hours: 24 * 90 },
} as const;
type Period = keyof typeof PERIODS;

interface Filters {
  q: string;
  action: string;
  entity: string;
  actor: string;
  period: Period;
  /** "hide": sign-ins, sign-outs, failed sign-ins and lockouts are left out. */
  signins: string;
}

function storedPageSize(): number {
  try {
    const n = Number(localStorage.getItem(PAGE_SIZE_KEY));
    return (PAGE_SIZES as readonly number[]).includes(n) ? n : DEFAULT_PAGE_SIZE;
  } catch {
    return DEFAULT_PAGE_SIZE;
  }
}

function storedShowFilters(): boolean {
  try {
    return localStorage.getItem(SHOW_FILTERS_KEY) !== "0";
  } catch {
    return true;
  }
}

/** Filters, page and page size live in the URL, so a filtered view can be
 *  bookmarked or shared and survives a reload. */
function useAuditParams() {
  const [params, setParams] = useSearchParams();
  const period = params.get("period") ?? ANY;
  const filters: Filters = {
    q: params.get("q") ?? "",
    action: params.get("action") ?? ANY,
    entity: params.get("entity") ?? ANY,
    actor: params.get("actor") ?? ANY,
    period: period in PERIODS ? (period as Period) : ANY,
    signins: params.get("signins") === "hide" ? "hide" : ANY,
  };
  const size = Number(params.get("size"));
  const pageSize = (PAGE_SIZES as readonly number[]).includes(size) ? size : storedPageSize();
  const page = Math.max(1, Math.floor(Number(params.get("page"))) || 1);

  /** Apply changes; anything other than a page change goes back to page 1. */
  const update = (patch: Partial<Filters> & { page?: number; size?: number }) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const [k, v] of Object.entries(patch)) {
          const isDefault = v === "" || v === ANY || (k === "page" && v === 1);
          if (isDefault) next.delete(k);
          else next.set(k, String(v));
        }
        if (patch.page === undefined) next.delete("page");
        return next;
      },
      { replace: true },
    );

  return { filters, page, pageSize, update };
}

function auditQuery(f: Filters, page: number, pageSize: number): string {
  const qs = new URLSearchParams({ limit: String(pageSize), offset: String((page - 1) * pageSize) });
  if (f.q) qs.set("q", f.q);
  if (f.action !== ANY) qs.set("action", f.action);
  if (f.entity !== ANY) qs.set("entity_type", f.entity);
  if (f.actor !== ANY) qs.set("actor", f.actor === SYSTEM ? "" : f.actor);
  if (f.signins === "hide") qs.set("no_sign_ins", "true");
  const { hours } = PERIODS[f.period];
  // Computed at fetch time, so a refetch slides the window forward.
  if (hours) qs.set("since", new Date(Date.now() - hours * 3600_000).toISOString());
  return `/audit?${qs}`;
}

export function AuditPage() {
  const { filters, page, pageSize, update } = useAuditParams();
  const [search, setSearch] = useState(filters.q);
  const [showFilters, setShowFilters] = useState(storedShowFilters);
  const searchRef = useRef<HTMLInputElement>(null);
  const debounce = useRef<number | undefined>(undefined);

  const log = useQuery({
    queryKey: ["audit", filters, page, pageSize],
    queryFn: () => api.get<NamedAuditPage>(auditQuery(filters, page, pageSize)),
    // Keep the current page on screen while the next one loads, instead of a skeleton flash.
    placeholderData: keepPreviousData,
  });
  const facets = useQuery({
    queryKey: ["audit-facets"],
    queryFn: () => api.get<AuditFacets>("/audit/facets"),
    staleTime: 60_000,
  });
  // Verification re-hashes the whole chain, so it runs once per visit and on
  // demand, not on every window focus.
  const verify = useQuery({
    queryKey: ["audit-verify"],
    queryFn: () => api.get<AuditVerification>("/audit/verify"),
    staleTime: 5 * 60_000,
    refetchOnWindowFocus: false,
  });

  const total = log.data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const rows = log.data?.items ?? [];
  // Dropdown filters only; search stays visible, so it isn't counted on the toggle.
  const activeFilters = [filters.action, filters.entity, filters.actor, filters.period].filter((v) => v !== ANY).length;
  const filtered = filters.q !== "" || activeFilters > 0 || filters.signins === "hide";

  // Landed past the end (the log shrank under a filter, or a stale link): go to the last page.
  const overshot = !log.isPlaceholderData && log.data !== undefined && page > pageCount;
  useEffect(() => {
    if (overshot) update({ page: pageCount });
  }, [overshot, pageCount]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => () => window.clearTimeout(debounce.current), []);

  useSearchHotkey(searchRef);

  const onSearch = (value: string) => {
    setSearch(value);
    window.clearTimeout(debounce.current);
    debounce.current = window.setTimeout(() => update({ q: value.trim() }), SEARCH_DEBOUNCE_MS);
  };

  const clearFilters = () => {
    window.clearTimeout(debounce.current);
    setSearch("");
    update({ q: "", action: ANY, entity: ANY, actor: ANY, period: ANY, signins: ANY });
  };

  const toggleFilters = () =>
    setShowFilters((shown) => {
      try {
        localStorage.setItem(SHOW_FILTERS_KEY, shown ? "0" : "1");
      } catch {
        // Storage unavailable (private mode): the choice lasts for this visit.
      }
      return !shown;
    });

  const setPageSize = (size: number) => {
    try {
      localStorage.setItem(PAGE_SIZE_KEY, String(size));
    } catch {
      // Storage unavailable (private mode): the URL still carries the choice.
    }
    // Keep the first row on screen in view rather than jumping back to the start.
    update({ size, page: Math.floor(((page - 1) * pageSize) / size) + 1 });
  };

  return (
    <div>
      <PageHeader
        title="Audit log"
        description={
          log.data
            ? `${total.toLocaleString()} ${filtered ? (total === 1 ? "entry matches" : "entries match") : total === 1 ? "entry" : "entries"}, newest first`
            : undefined
        }
        info="An append-only, hash-chained record of every privileged action. Rows cannot be edited or deleted; Re-verify recomputes the chain from the first entry. Names are as they are now: a renamed target shows its new name."
        actions={
          <ChainStatus
            verify={verify.data}
            pending={verify.isPending}
            failed={verify.isError}
            checking={verify.isFetching}
            onRecheck={() => verify.refetch()}
          />
        }
      />
      <PageBody className="space-y-3">
        {/* Toolbar */}
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <div className="min-w-0 flex-1 sm:w-72 sm:flex-none">
              <Input
                ref={searchRef}
                type="search"
                aria-label="Search the audit log"
                placeholder="Search names, actions, details…"
                leading={<Search />}
                trailing={
                  search ? (
                    <button
                      type="button"
                      aria-label="Clear search"
                      onClick={() => onSearch("")}
                      className="grid size-6 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:text-fg"
                    >
                      <X className="size-3.5" />
                    </button>
                  ) : (
                    <Kbd className="mr-1.5">/</Kbd>
                  )
                }
                value={search}
                onChange={(e) => onSearch(e.target.value)}
              />
            </div>
            <Button
              size="md"
              variant={showFilters ? "secondary" : "ghost"}
              aria-expanded={showFilters}
              aria-controls="audit-filters"
              onClick={toggleFilters}
            >
              <SlidersHorizontal /> {showFilters ? "Hide filters" : "Filters"}
              {activeFilters > 0 && (
                <span className="rounded-full bg-accent px-1.5 font-mono text-2xs text-accent-fg tabular-nums">
                  {activeFilters}
                </span>
              )}
            </Button>
            {filtered && (
              <Button size="md" variant="ghost" onClick={clearFilters}>
                <X /> Clear
              </Button>
            )}
            {log.isFetching && !log.isPending && <Spinner className="ml-1" />}
            <div className="ml-auto flex shrink-0 items-center gap-2">
              <Switch
                id="audit-hide-sign-ins"
                checked={filters.signins === "hide"}
                onCheckedChange={(hide) => update({ signins: hide ? "hide" : ANY })}
                aria-label="Hide sign-ins"
              />
              <Label htmlFor="audit-hide-sign-ins" className="hidden cursor-pointer text-sm font-normal sm:inline">
                Hide sign-ins
              </Label>
            </div>
          </div>
          {showFilters && (
            <div id="audit-filters" className="flex flex-wrap items-center gap-2">
              <FilterSelect
                label="Filter by action"
                className="w-[calc(50%-0.25rem)] sm:w-48"
                value={filters.action}
                onChange={(action) => update({ action })}
                options={[
                  { value: ANY, label: "All actions" },
                  ...(facets.data?.actions ?? []).map((a) => ({ value: a, label: auditActionLabel(a) })),
                ]}
              />
              <FilterSelect
                label="Filter by entity"
                className="w-[calc(50%-0.25rem)] sm:w-36"
                value={filters.entity}
                onChange={(entity) => update({ entity })}
                options={[
                  { value: ANY, label: "All entities" },
                  ...(facets.data?.entity_types ?? []).map((t) => ({ value: t, label: t })),
                ]}
              />
              <FilterSelect
                label="Filter by actor"
                className="w-[calc(50%-0.25rem)] sm:w-56"
                value={filters.actor}
                onChange={(actor) => update({ actor })}
                options={[
                  { value: ANY, label: "All actors" },
                  ...(facets.data?.actors ?? []).map((a) => ({ value: a || SYSTEM, label: a || "system" })),
                ]}
              />
              <FilterSelect
                label="Filter by time"
                className="w-[calc(50%-0.25rem)] sm:w-36"
                value={filters.period}
                onChange={(period) => update({ period: period as Period })}
                options={Object.entries(PERIODS).map(([value, p]) => ({ value, label: p.label }))}
              />
            </div>
          )}
        </div>

        <Panel className="overflow-hidden">
          {log.isPending ? (
            <TableSkeleton rows={6} cols={4} />
          ) : log.isError ? (
            <ErrorState message={(log.error as Error).message} onRetry={() => void log.refetch()} />
          ) : rows.length > 0 ? (
            <>
              {/* Fixed columns: a long detail wraps inside its own cell instead of
                  pushing Actor, Entity and When out of view. */}
              <Table
                className={cn(
                  "table-fixed",
                  "@max-2xl:[&_tr>*:nth-child(4)]:hidden @max-xl:[&_tr>*:nth-child(3)]:hidden @max-lg:[&_tr>*:nth-child(1)]:hidden",
                  log.isPlaceholderData && "opacity-60 transition-opacity",
                )}
                framed={false}
              >
                <Thead>
                  <Tr>
                    <Th className="w-16">#</Th>
                    <Th>What happened</Th>
                    <Th className="w-44">Actor</Th>
                    <Th className="w-48">Entity</Th>
                    <Th className="w-40 text-right">When</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {rows.map((e) => (
                    <AuditRow key={e.id} entry={e} />
                  ))}
                </Tbody>
              </Table>
              <Pagination
                page={Math.min(page, pageCount)}
                pageCount={pageCount}
                total={total}
                pageSize={pageSize}
                setPage={(p) => update({ page: p })}
                pageSizeOptions={PAGE_SIZES}
                onPageSizeChange={setPageSize}
              />
            </>
          ) : filtered ? (
            <EmptyState
              icon={Search}
              title="No matching entries"
              description="Try a different search, action, actor or time range."
              action={
                <Button size="sm" onClick={clearFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={ScrollText}
              title="No audit entries yet"
              description="Privileged actions are recorded here as they happen."
            />
          )}
        </Panel>
      </PageBody>
    </div>
  );
}

function AuditRow({ entry: e }: { entry: NamedAuditEntry }) {
  const sentence = auditSentence(e);
  const entity = entityLink(e);
  return (
    <Tr className="align-top">
      <Td className="font-mono text-2xs text-fg-subtle tabular-nums">{e.id}</Td>
      <Td className="min-w-0">
        <div className="text-sm text-fg-muted">
          <SentenceView sentence={sentence} who={false} />
        </div>
        <DetailLine text={auditDetails(e.details)} />
      </Td>
      <Td className="min-w-0">
        {actorLabel(e) ? (
          <span className="flex min-w-0 items-center gap-2" title={e.actor_email || undefined}>
            <Avatar name={actorLabel(e)} size="sm" />
            <span className="truncate text-fg-muted">{actorLabel(e)}</span>
          </span>
        ) : (
          <span className="text-fg-subtle">RiftScope</span>
        )}
      </Td>
      <Td className="min-w-0">
        <span className="block truncate text-sm">{entity ? <Pieces pieces={[entity]} /> : null}</span>
        <span className="font-mono text-2xs text-fg-subtle">{auditEntityLabel(e.entity_type)}</span>
      </Td>
      <Td className="text-right">
        <Tooltip content={`${absoluteTime(e.created_at)} · hash ${e.hash.slice(0, 12)}…`}>
          <button type="button" className="-my-1 cursor-default py-1 font-mono text-xs text-fg-muted tabular-nums">
            {stamp(e.created_at)}
          </button>
        </Tooltip>
      </Td>
    </Tr>
  );
}

/** The entity column: the thing an entry is about, by name, linked to its page. */
function entityLink(e: NamedAuditEntry): Piece | null {
  const name = e.entity_name || "";
  if (!name && e.entity_type !== "scan") return null;
  switch (e.entity_type) {
    case "finding":
      return { text: name, to: `/findings/${e.entity_id}` };
    case "target":
      return { text: name, to: `/targets/${e.entity_id}` };
    case "project":
    case "engagement":
      return { text: name, to: `/projects/${e.entity_id}` };
    case "scan":
      return { text: e.target_name ? `Scan of ${e.target_name}` : "Scan", to: `/scans/${e.entity_id}` };
    case "organization":
      return { text: name, to: `/admin/organizations?org=${e.entity_id}` };
    case "ai_proposal":
      return { text: name, to: "/admin/ai" };
    default:
      return { text: name };
  }
}

function FilterSelect({
  label,
  value,
  onChange,
  options,
  className,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string }[];
  className?: string;
}) {
  // A value from the URL that the facets don't list (yet) still needs an item to render.
  const known = options.some((o) => o.value === value);
  return (
    <div className={className}>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger aria-label={label}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent className="max-h-72">
          {options.map((o) => (
            <SelectItem key={o.value} value={o.value}>
              {o.label}
            </SelectItem>
          ))}
          {!known && <SelectItem value={value}>{value}</SelectItem>}
        </SelectContent>
      </Select>
    </div>
  );
}

/** The signed checkpoints, behind a tip: how many, what the newest covers,
 *  what does not hold, and the key's fingerprint to keep elsewhere. */
function Checkpoints({ found }: { found: AuditCheckpoints }) {
  return (
    <InfoTip label="Signed checkpoints of the audit log" title="Signed checkpoints" align="end" side="bottom">
      <div className="space-y-2 text-xs text-fg-muted">
        {found.count === 0 ? (
          <p>None signed yet. Until one is, the log is held by its hash chain only.</p>
        ) : (
          <p>
            {found.count.toLocaleString()} signed. The newest, of {found.newest_at ? dayTime(found.newest_at) : "an unknown time"},
            covers the log up to entry #{found.newest_through_id}; {found.entries_after.toLocaleString()} newer{" "}
            {found.entries_after === 1 ? "entry is" : "entries are"} held by the chain only until the next one.
          </p>
        )}
        {found.problems.length > 0 && (
          <ul role="alert" className="list-disc space-y-1 pl-4 text-danger">
            {found.problems.map((problem) => (
              <li key={problem}>{problem}</li>
            ))}
          </ul>
        )}
        {found.gaps.map((gap) => (
          <p key={gap.after}>
            No checkpoint between {dayTime(gap.after)} and {dayTime(gap.before)}: the installation was off, or
            checkpoints were removed.
          </p>
        ))}
        <p>
          A checkpoint signs where the chain stood. A chain recomputed after a change no longer has the hash a
          checkpoint signed. Keep the key's fingerprint somewhere else: it tells this installation's checkpoints
          from any other's.
        </p>
        <CopyField value={found.key_fingerprint} label="Signing key fingerprint (SHA-256)" wrap />
      </div>
    </InfoTip>
  );
}

function ChainStatus({
  verify,
  pending,
  failed,
  checking,
  onRecheck,
}: {
  verify: AuditVerification | undefined;
  pending: boolean;
  failed: boolean;
  checking: boolean;
  onRecheck: () => void;
}) {
  // A check that failed proves nothing either way, so it replaces any earlier
  // "intact" result instead of leaving that on screen.
  if (failed && !checking) {
    return (
      <div role="alert" className="flex items-center gap-2">
        <Badge tone="danger">
          <ShieldAlert /> Couldn't verify the chain
        </Badge>
        <Button size="sm" variant="secondary" onClick={onRecheck}>
          <CircleCheck /> Re-verify
        </Button>
      </div>
    );
  }
  if (pending || !verify) {
    return (
      <span className="flex items-center gap-2 text-xs text-fg-muted">
        <Spinner /> Verifying chain
      </span>
    );
  }
  const chainOk = verify.chain_ok ?? verify.ok;
  return (
    <div className="flex items-center gap-2">
      {verify.ok ? (
        <Badge tone="accent">
          <ShieldCheck /> Chain intact
        </Badge>
      ) : chainOk ? (
        // The chain is a valid chain, and not the one a checkpoint signed.
        <Badge tone="danger">
          <ShieldAlert /> Does not match a signed checkpoint
        </Badge>
      ) : (
        <Badge tone="danger">
          <ShieldAlert /> Broken at #{verify.first_bad_id}
        </Badge>
      )}
      {verify.checkpoints && <Checkpoints found={verify.checkpoints} />}
      <span className="font-mono text-2xs text-fg-subtle tabular-nums">{verify.entries.toLocaleString()} entries</span>
      <Button size="sm" variant="secondary" loading={checking} onClick={onRecheck}>
        {!checking && <CircleCheck />} Re-verify
      </Button>
    </div>
  );
}
