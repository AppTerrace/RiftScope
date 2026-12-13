import * as DialogPrimitive from "@radix-ui/react-dialog";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import type { LucideIcon } from "lucide-react";
import {
  ArrowRight,
  CornerDownLeft,
  Crosshair,
  FileText,
  FolderKanban,
  List as ListIcon,
  LogOut,
  Monitor,
  Moon,
  Plus,
  Radar,
  Search,
  ShieldAlert,
  Sun,
} from "lucide-react";
import { useMemo, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";

import { Kbd } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { displayAddress } from "@/lib/format";
import { score } from "@/lib/fuzzy";
import { ADMIN_NAV, NAV, START_ACTIONS, canSee, targetPath } from "@/lib/nav";
import { FINDING_STATUS, scanLabel } from "@/lib/labels";
import { recentItems, type RecentKind } from "@/lib/recent";
import type { FindingRow, Project, Report, ScanRow } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { useDebounced } from "@/lib/useDebounced";
import { useTheme } from "@/lib/useTheme";

interface Command {
  /** Shown only for a typed search (e.g. "New scan on <target>"). */
  searchOnly?: boolean;
  id: string;
  group: string;
  label: string;
  hint?: string;
  /** Extra text that matches but isn't shown, e.g. a finding's CVE. */
  keywords?: string;
  icon: LucideIcon;
  keys?: string[];
  run: () => void;
}

/** Records (projects, targets, findings) only appear once there is a query, and
 *  at most this many per kind, so pages and actions stay at the top when empty. */
const MAX_PER_RECORD_GROUP = 6;
const RECENT_ICON: Record<RecentKind, LucideIcon> = {
  project: FolderKanban,
  target: Crosshair,
  scan: Radar,
  finding: ShieldAlert,
};
const RECORD_GROUPS = new Set(["Projects", "Targets", "Scans", "Findings", "Reports"]);
/** How many candidates to fetch per server-side search. */
const SEARCH_MATCHES = 20;

function rank(query: string, c: Command): number {
  return Math.max(
    score(query, c.label),
    score(query, c.hint ?? "") - 20,
    score(query, c.keywords ?? "") - 20,
  );
}

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const navigate = useNavigate();
  const { can, logout } = useAuth();
  const { setTheme } = useTheme();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);

  // The same cached lists the pages use; fetched the first time the menu opens.
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: open && can("projects:read"),
    staleTime: 30_000,
  });
  const targets = useQuery({
    queryKey: ["targets"],
    queryFn: () => api.get<TargetRow[]>("/targets"),
    enabled: open && can("targets:read"),
    staleTime: 30_000,
  });
  // Findings are searched on the server, once the typing pauses: there can be
  // far too many to hold here. The best matches come back, most urgent first.
  const recordQuery = useDebounced(query.trim());
  const findings = useQuery({
    queryKey: ["findings", "search", recordQuery],
    queryFn: () =>
      api.getPage<FindingRow>(`/findings?q=${encodeURIComponent(recordQuery)}&limit=${SEARCH_MATCHES}`),
    enabled: open && can("findings:read") && recordQuery.length >= 2,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
  });
  // Scans and reports, found by name once something is typed.
  const scans = useQuery({
    queryKey: ["scans", "palette"],
    queryFn: () => api.get<ScanRow[]>("/scans?limit=200"),
    enabled: open && can("targets:read") && query.trim().length >= 2,
    staleTime: 30_000,
  });
  const reports = useQuery({
    queryKey: ["reports", "search", recordQuery],
    queryFn: () => api.get<Report[]>(`/reports?q=${encodeURIComponent(recordQuery)}&limit=${SEARCH_MATCHES}`),
    enabled: open && can("reports:read") && recordQuery.length >= 2,
    staleTime: 30_000,
  });
  const loadingRecords =
    projects.isFetching || targets.isFetching || findings.isFetching || scans.isFetching || reports.isFetching;
  const recent = useMemo(() => (open ? recentItems() : []), [open]);

  const commands = useMemo<Command[]>(() => {
    const close = (fn: () => void) => () => {
      onOpenChange(false);
      fn();
    };
    return [
      // Start work: each opens its page with the dialog open.
      ...START_ACTIONS.filter((a) => can(a.permission)).map((a) => ({
        id: `start-${a.id}`,
        group: "Start",
        label: a.label,
        icon: Plus,
        keys: ["N", a.key.toUpperCase()],
        run: close(() => navigate(a.to)),
      })),
      // What this person opened last.
      ...recent.map((r) => ({
        id: `recent-${r.to}`,
        group: "Recently opened",
        label: r.label,
        hint: r.kind,
        icon: RECENT_ICON[r.kind],
        run: close(() => navigate(r.to)),
      })),
      // The menu's pages, then the Admin area's, which the menu reaches in one entry.
      ...[...NAV, ...ADMIN_NAV.slice(1)].filter((n) => canSee(n, can)).map((n) => ({
        id: `go-${n.id}`,
        group: "Go to",
        label: n.group === "Admin" ? `Admin · ${n.label}` : n.label,
        hint: n.description,
        icon: n.icon,
        keys: ["G", n.key.toUpperCase()],
        run: close(() => navigate(n.to)),
      })),
      { id: "theme-light", group: "Appearance", label: "Light theme", icon: Sun, run: close(() => setTheme("light")) },
      { id: "theme-dark", group: "Appearance", label: "Dark theme", icon: Moon, run: close(() => setTheme("dark")) },
      { id: "theme-system", group: "Appearance", label: "Match system theme", icon: Monitor,
        run: close(() => setTheme("system")) },
      { id: "logout", group: "Account", label: "Sign out", icon: LogOut, run: close(() => void logout()) },
      ...(projects.data ?? []).map((p) => ({
        id: `project-${p.id}`,
        group: "Projects",
        label: p.name,
        hint: p.organization_name,
        icon: FolderKanban,
        run: close(() => navigate(`/projects/${p.id}`)),
      })),
      ...(targets.data ?? []).map((t) => ({
        id: `target-${t.id}`,
        group: "Targets",
        label: t.label || t.hostname,
        hint: `${displayAddress(t.base_url)} · ${t.project_name}`,
        keywords: t.hostname,
        icon: Crosshair,
        run: close(() => navigate(targetPath(t.project_id, t.id))),
      })),
      ...(targets.data ?? [])
        .filter((t) => can("scans:run") && t.actionable)
        .map((t) => ({
          id: `scan-on-${t.id}`,
          group: "Start",
          label: `New scan on ${t.label || t.hostname}…`,
          keywords: `${t.label} ${t.hostname} scan`,
          icon: Plus,
          searchOnly: true,
          run: close(() => navigate(`/scans?new=1&target=${t.id}`)),
        })),
      ...(scans.data ?? []).map((s) => ({
        id: `scan-${s.id}`,
        group: "Scans",
        label: scanLabel(s),
        hint: s.status,
        keywords: `${s.target_hostname} ${s.profile}`,
        icon: Radar,
        run: close(() => navigate(`/scans/${s.id}`)),
      })),
      ...(reports.data ?? []).map((r) => ({
        id: `report-${r.id}`,
        group: "Reports",
        label: r.title,
        hint: r.project_name ?? "",
        icon: FileText,
        run: close(() => navigate(`/reports?project=${r.project_id}&q=${encodeURIComponent(r.title)}`)),
      })),
      ...(findings.data?.items ?? []).map((f) => ({
        id: `finding-${f.id}`,
        group: "Findings",
        label: f.title,
        hint: `${f.target_label || f.target_hostname} · ${FINDING_STATUS[f.status]?.label ?? f.status}`,
        keywords: `${f.cwe} ${f.cve} ${f.endpoint} ${f.param} ${f.owasp_category}`,
        icon: ShieldAlert,
        run: close(() => navigate(`/findings/${f.id}`)),
      })),
      ...(can("findings:read") && recordQuery.length >= 2
        ? [
            {
              id: "findings-all",
              group: "Findings",
              label: `All findings matching “${recordQuery}”`,
              keywords: recordQuery,
              icon: ListIcon,
              run: close(() => navigate(`/findings?q=${encodeURIComponent(recordQuery)}`)),
            },
          ]
        : []),
    ];
  }, [can, logout, navigate, onOpenChange, setTheme, projects.data, targets.data, findings.data, scans.data,
    reports.data, recent, recordQuery]);

  const results = useMemo(() => {
    if (!query) return commands.filter((c) => !RECORD_GROUPS.has(c.group) && !c.searchOnly);
    // Best match first within a group; groups ordered by their best match.
    const groups = new Map<string, { c: Command; s: number }[]>();
    for (const c of commands) {
      // An exact server match can span several fields or match only the filename.
      const s = c.group === "Reports" && query.trim() === recordQuery
        ? Math.max(0, rank(query, c))
        : rank(query, c);
      if (s < 0) continue;
      groups.set(c.group, [...(groups.get(c.group) ?? []), { c, s }]);
    }
    return [...groups.entries()]
      .map(([group, hits]) => {
        hits.sort((a, b) => b.s - a.s);
        return { hits: RECORD_GROUPS.has(group) ? hits.slice(0, MAX_PER_RECORD_GROUP) : hits, best: hits[0]!.s };
      })
      .sort((a, b) => b.best - a.best)
      .flatMap((g) => g.hits.map((h) => h.c));
  }, [commands, query, recordQuery]);

  const clamped = Math.min(active, Math.max(results.length - 1, 0));

  function move(to: number) {
    setActive(to);
    // Keep the highlighted row in view as the list scrolls.
    const id = results[to]?.id;
    if (id) requestAnimationFrame(() => document.getElementById(`cmd-${id}`)?.scrollIntoView({ block: "nearest" }));
  }

  function onKeyDown(e: KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      move((clamped + 1) % Math.max(results.length, 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      move((clamped - 1 + results.length) % Math.max(results.length, 1));
    } else if (e.key === "Home" && results.length > 0) {
      e.preventDefault();
      move(0);
    } else if (e.key === "End" && results.length > 0) {
      e.preventDefault();
      move(results.length - 1);
    } else if (e.key === "Enter") {
      e.preventDefault();
      results[clamped]?.run();
    }
  }

  return (
    <DialogPrimitive.Root
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) {
          setQuery("");
          setActive(0);
        }
      }}
    >
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-[var(--overlay)] animate-[rs-fade-in_var(--dur-fast)_var(--ease-out)] data-[state=closed]:animate-[rs-fade-out_var(--dur-fast)_var(--ease-in)_forwards]" />
        <DialogPrimitive.Content
          aria-describedby={undefined}
          onKeyDown={onKeyDown}
          className="fixed top-[14vh] left-1/2 z-50 w-[calc(100vw-2rem)] max-w-[560px] -translate-x-1/2 overflow-hidden rounded-[var(--radius-lg)] border border-border bg-surface shadow-[var(--shadow-pop)] animate-[rs-drop-in_var(--dur-base)_var(--ease-out)] focus:outline-none data-[state=closed]:animate-[rs-drop-out_var(--dur-fast)_var(--ease-in)_forwards]"
        >
          <DialogPrimitive.Title className="sr-only">Command menu</DialogPrimitive.Title>
          <div className="flex h-12 items-center gap-2.5 border-b border-border px-3.5">
            <Search className="size-4 shrink-0 text-fg-subtle" aria-hidden />
            <input
              role="combobox"
              aria-expanded
              aria-controls="rs-command-list"
              aria-activedescendant={results[clamped] ? `cmd-${results[clamped].id}` : undefined}
              aria-label="Search pages, projects, targets, findings and reports"
              placeholder="Jump to a page, project, target, finding or report…"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setActive(0);
              }}
              className="h-full flex-1 bg-transparent text-base text-fg placeholder:text-fg-subtle focus:outline-none"
            />
            <Kbd>Esc</Kbd>
          </div>

          <div id="rs-command-list" role="listbox" aria-label="Results" className="max-h-[360px] overflow-y-auto p-1.5">
            {results.length === 0 && (
              <p className="px-3 py-8 text-center text-sm text-fg-muted">
                {loadingRecords ? (
                  "Searching…"
                ) : (
                  <>
                    Nothing matches <span className="font-mono text-fg">“{query}”</span>
                  </>
                )}
              </p>
            )}
            {results.map((c, i) => {
              const header = i === 0 || results[i - 1]!.group !== c.group ? c.group : null;
              const Icon = c.icon;
              const selected = i === clamped;
              return (
                <div key={c.id}>
                  {header && <div className="label-mono px-2.5 pt-2.5 pb-1">{header}</div>}
                  {/* Keyboard is handled by the combobox input via aria-activedescendant. */}
                  {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus */}
                  <div
                    id={`cmd-${c.id}`}
                    role="option"
                    aria-selected={selected}
                    onMouseMove={() => setActive(i)}
                    onClick={c.run}
                    className={cn(
                      "flex h-9 cursor-default items-center gap-2.5 rounded-[var(--radius-md)] px-2.5 text-sm",
                      selected ? "bg-surface-active text-fg" : "text-fg-muted",
                    )}
                  >
                    <Icon className="size-4 shrink-0" aria-hidden />
                    <span className={cn("min-w-0 shrink truncate", selected && "text-fg")}>{c.label}</span>
                    {c.hint && <span className="min-w-12 flex-1 truncate text-xs text-fg-subtle">{c.hint}</span>}
                    <span className="ml-auto flex shrink-0 items-center gap-1">
                      {selected ? (
                        <CornerDownLeft className="size-3.5 text-fg-subtle" aria-hidden />
                      ) : (
                        c.keys?.map((k) => <Kbd key={k}>{k}</Kbd>)
                      )}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex h-9 items-center gap-4 border-t border-border bg-bg-subtle px-3.5 text-xs text-fg-subtle">
            <span className="flex items-center gap-1.5">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> navigate
            </span>
            <span className="flex items-center gap-1.5">
              <Kbd>↵</Kbd> open
            </span>
            <span className="ml-auto flex items-center gap-1.5">
              <ArrowRight className="size-3" aria-hidden /> {results.length} {results.length === 1 ? "result" : "results"}
            </span>
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
