import * as DialogPrimitive from "@radix-ui/react-dialog";
import { ChevronDown, ChevronRight, Download, Info, KeyRound, Keyboard, LockKeyhole, LogOut, Menu, Monitor, MonitorSmartphone, Moon, PanelLeftClose, PanelLeftOpen, Search, ShieldCheck, Sun, X } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { Fragment, Suspense, useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useMatch, useNavigate } from "react-router-dom";

import { Wordmark, LogoMark } from "@/components/brand/Logo";
import {
  Avatar,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  Kbd,
  LoadingState,
  Tooltip,
} from "@/components/ui";
import { ChangePasswordDialog } from "@/features/account/ChangePasswordDialog";
import { usePendingApprovals } from "@/features/approvals/usePendingApprovals";
import { useAuth } from "@/features/auth/useAuth";
import { SecondFactorSuggestion } from "@/features/account/SecondFactorSuggestion";
import { LicenseBanner } from "@/features/licensing/LicenseBanner";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { downloadFrom } from "@/lib/download";
import { ADMIN_ENTRY, ADMIN_NAV, GROUPS, NAV, START_ACTIONS, adminNavFor, canSee, navFor, type NavItem } from "@/lib/nav";
import { ROLE_LABEL, UNRESOLVED_STATUSES, scanLabel } from "@/lib/labels";
import { recentKindOf, rememberRecent } from "@/lib/recent";
import type { Theme } from "@/lib/theme";
import type { Finding, FindingSummary, FindingViewCounts, Project, ScanRow } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { useDocumentTitle } from "@/lib/useDocumentTitle";
import { modKey, useHotkeys } from "@/lib/useHotkeys";
import { useTheme } from "@/lib/useTheme";
import { CommandPalette } from "./CommandPalette";
import { RouteErrorBoundary } from "./RouteErrorBoundary";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { StatusBar } from "./StatusBar";

const SIDEBAR_KEY = "rs-sidebar-collapsed";

/** How a role reads in the header (the API sends "ClientViewer"). */


function getStoredSidebarCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_KEY) === "1";
  } catch {
    return false;
  }
}

function storeSidebarCollapsed(collapsed: boolean): void {
  try {
    localStorage.setItem(SIDEBAR_KEY, collapsed ? "1" : "0");
  } catch {
    /* storage may be unavailable (private mode, sandboxed frames) */
  }
}

/** When the menu shows its labels: from lg up (the sidebar), never (collapsed
 *  to icons), or always (the phone drawer). Each class is written out whole so
 *  Tailwind can see it. */
type LabelMode = "lg" | "never" | "always";
/** Whole class lists per mode, none fighting another at the same breakpoint
 *  ("hidden" beside "block" would leave the winner to the stylesheet's order). */
const LABELS: Record<
  LabelMode,
  { justify: string; label: string; trail: string; heading: string; keys: string }
> = {
  lg: {
    justify: "justify-center lg:justify-start",
    label: "hidden truncate lg:inline",
    trail: "ml-auto hidden items-center gap-1 lg:flex",
    heading: "label-mono hidden px-2 pb-1 lg:block",
    keys: "ml-auto hidden items-center gap-0.5 lg:flex",
  },
  never: { justify: "justify-center", label: "hidden", trail: "hidden", heading: "hidden", keys: "hidden" },
  always: {
    justify: "justify-start",
    label: "truncate",
    trail: "ml-auto flex items-center gap-1",
    heading: "label-mono px-2 pb-1",
    keys: "ml-auto flex items-center gap-0.5",
  },
};

interface Crumb {
  label: string;
  to?: string;
}

/** The trail to the current page. Project, target and finding pages name what
 *  they show; they read the same cached queries those pages load, so this
 *  costs no extra request. */
function useBreadcrumbs(pathname: string): Crumb[] {
  const { can } = useAuth();
  const projectMatch = useMatch("/projects/:id");
  const targetMatch = useMatch("/targets/:targetId");
  const scanMatch = useMatch("/scans/:scanId");
  const findingMatch = useMatch("/findings/:findingId");
  const projectId = projectMatch?.params.id;
  const targetId = targetMatch?.params.targetId;
  const scanId = scanMatch?.params.scanId;
  const findingId = findingMatch && findingMatch.params.findingId !== "rules" ? findingMatch.params.findingId : undefined;
  const project = useQuery({
    queryKey: ["project", projectId],
    queryFn: () => api.get<Project>(`/projects/${projectId}`),
    enabled: !!projectId,
    retry: false,
  });
  const target = useQuery({
    queryKey: ["target", targetId],
    queryFn: () => api.get<TargetRow>(`/targets/${targetId}`),
    // A role that may not read targets is told so by the page; the trail asks nothing.
    enabled: !!targetId && can("targets:read"),
    retry: false,
  });
  const scan = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.get<ScanRow>(`/scans/${scanId}`),
    enabled: !!scanId && can("targets:read"),
    retry: false,
  });
  const finding = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => api.get<Finding>(`/findings/${findingId}`),
    enabled: !!findingId,
    retry: false,
  });

  // Account pages are reached from the account menu, not the sidebar.
  if (pathname === "/account/tokens") return [{ label: "Account" }, { label: "API tokens" }];
  if (pathname === "/account/second-factor") return [{ label: "Account" }, { label: "Second factor" }];
  if (pathname === "/account/sessions") return [{ label: "Account" }, { label: "Sessions" }];
  if (pathname === "/gallery") return [{ label: "About RiftScope", to: "/about" }, { label: "Design system" }];
  if (pathname === "/about") return [{ label: "About RiftScope" }];
  const current = navFor(pathname);
  if (!current) return [{ label: "Not found" }];
  if (current.id === ADMIN_ENTRY.id) {
    const page = adminNavFor(pathname);
    if (!page || page.id === "admin-overview") return [{ label: "Admin" }];
    return [{ label: "Admin", to: "/admin" }, { label: page.label }];
  }
  if (projectId) return [{ label: "Projects", to: "/projects" }, { label: project.data?.name ?? "Project" }];
  // A target and a scan sit in their own sections; where they belong (project,
  // client, target) is named in the page's own header.
  if (targetId) {
    const t = target.data;
    return [{ label: "Targets", to: "/targets" }, { label: t ? t.label || t.hostname : "Target" }];
  }
  if (scanId) {
    const s = scan.data;
    return [{ label: "Scans", to: "/scans" }, { label: s ? scanLabel(s) : "Scan" }];
  }
  if (pathname === "/findings/rules") {
    return [{ label: "Findings", to: "/findings" }, { label: "False-positive rules" }];
  }
  if (findingId) return [{ label: "Findings", to: "/findings" }, { label: finding.data?.title ?? "Finding" }];
  return [{ label: current.label }];
}

/** One entry of the menu. `labels`: always (the phone drawer) or from lg up,
 *  unless the sidebar is collapsed to its icons. */
function NavEntry({
  item,
  mode,
  count,
  onNavigate,
}: {
  item: NavItem;
  mode: LabelMode;
  count?: number;
  onNavigate?: () => void;
}) {
  const l = LABELS[mode];
  return (
    <Tooltip content={item.label} side="right">
      <NavLink
        to={item.to}
        end={item.to === "/"}
        onClick={onNavigate}
        className={({ isActive }) =>
          cn(
            "group/nav relative flex h-8 pointer-coarse:h-11 items-center gap-2.5 rounded-[var(--radius-md)] px-2 text-sm",
            "transition-colors duration-[var(--dur-fast)]",
            l.justify,
            isActive ? "bg-surface-active font-medium text-fg" : "text-fg-muted hover:bg-surface-hover hover:text-fg",
          )
        }
      >
        {({ isActive }) => (
          <>
            {isActive && (
              <span aria-hidden className="absolute top-1.5 bottom-1.5 -left-2 w-[2px] rounded-r bg-accent-line" />
            )}
            <item.icon className="size-4 shrink-0" aria-hidden />
            <span className={l.label}>{item.label}</span>
            <span className={l.trail}>
              {count ? (
                <span
                  className={cn(
                    "font-mono text-2xs tabular-nums group-hover/nav:hidden group-focus-visible/nav:hidden",
                    item.id === "approvals" ? "rounded-[var(--radius-sm)] bg-accent px-1.5 text-accent-fg" : "text-fg-subtle",
                  )}
                >
                  {count}
                </span>
              ) : null}
              <span className="hidden items-center gap-0.5 group-hover/nav:flex group-focus-visible/nav:flex">
                <Kbd>G</Kbd>
                <Kbd>{item.key.toUpperCase()}</Kbd>
              </span>
            </span>
          </>
        )}
      </NavLink>
    </Tooltip>
  );
}

/** The menu's sections, with Admin last. Shared by the sidebar and the phone drawer. */
function NavSections({
  items,
  showAdmin,
  mode,
  counts,
  onNavigate,
}: {
  items: NavItem[];
  showAdmin: boolean;
  mode: LabelMode;
  counts: Partial<Record<string, number>>;
  onNavigate?: () => void;
}) {
  return (
    <>
      <nav aria-label="Primary" className="flex-1 overflow-y-auto px-2 pb-3">
        {GROUPS.map((group) => {
          const inGroup = items.filter((n) => n.group === group);
          if (inGroup.length === 0) return null;
          return (
            <div key={group} className="mt-3 first:mt-1">
              {group !== "Home" && (
                <div className={LABELS[mode].heading}>{group}</div>
              )}
              <ul className="space-y-px">
                {inGroup.map((n) => (
                  <li key={n.id}>
                    <NavEntry item={n} mode={mode} count={counts[n.id]} onNavigate={onNavigate} />
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </nav>
      {showAdmin && (
        <div className="border-t border-border p-2">
          <NavEntry item={ADMIN_ENTRY} mode={mode} onNavigate={onNavigate} />
        </div>
      )}
    </>
  );
}

export function AppShell() {
  const { user, can, logout } = useAuth();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const mainRef = useRef<HTMLElement>(null);
  // <main> is the scroll container, so a new page would otherwise open where the last one was scrolled to.
  useEffect(() => {
    mainRef.current?.scrollTo({ top: 0 });
  }, [location.pathname]);
  const [commandOpen, setCommandOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [passwordOpen, setPasswordOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  useEffect(() => setDrawerOpen(false), [location.pathname]);
  const [collapsed, setCollapsed] = useState(getStoredSidebarCollapsed);
  const toggleSidebar = () =>
    setCollapsed((c) => {
      storeSidebarCollapsed(!c);
      return !c;
    });
  // From md to lg the sidebar is the icon rail; from lg up it shows labels unless
  // collapsed; below md it is a drawer.
  const sidebarMode: LabelMode = collapsed ? "never" : "lg";

  const visible = NAV.filter((n) => canSee(n, can));
  const showAdmin = ADMIN_NAV.slice(1).some((n) => canSee(n, can));
  const client = user?.role === "ClientViewer";
  const views = useQuery({
    queryKey: ["findings", "views"],
    queryFn: () => api.get<FindingViewCounts>("/findings/views"),
    enabled: can("findings:read") && !client,
    staleTime: 60_000,
  });
  // A client viewer's counts come by status, as their Findings page reads them.
  const everyStatus = useQuery({
    queryKey: ["findings", "summary", "by-status"],
    queryFn: () => api.get<FindingSummary>("/findings/summary"),
    enabled: can("findings:read") && client,
    staleTime: 60_000,
  });
  const pending = usePendingApprovals();
  // The Findings badge counts the queue this person opens on: their own
  // assigned findings for a developer; for a client viewer, the confirmed
  // open findings, not those still awaiting the testers' review; open work
  // for everyone else.
  const findingsCount = client
    ? confirmedOpen(everyStatus.data)
    : user?.role === "Developer"
      ? views.data?.mine
      : views.data?.open;
  const counts = { findings: findingsCount, approvals: pending.count };

  const crumbs = useBreadcrumbs(location.pathname);
  // Remember the record on screen, for the command palette's "Recently opened".
  const recentLabel = crumbs[crumbs.length - 1]?.label ?? "";
  useEffect(() => {
    const kind = recentKindOf(location.pathname);
    const generic = ["Project", "Target", "Scan", "Finding"].includes(recentLabel);
    if (kind && recentLabel && !generic) rememberRecent({ kind, label: recentLabel, to: location.pathname });
  }, [location.pathname, recentLabel]);
  // Tab title: most specific first ("Storefront · Q4 Assessment · Projects · RiftScope").
  useDocumentTitle(...crumbs.map((c) => c.label).reverse());

  useHotkeys({
    onCommand: () => setCommandOpen((o) => !o),
    onHelp: () => setHelpOpen(true),
    onToggleSidebar: toggleSidebar,
    onGo: (key) => {
      const target = [...visible, ...ADMIN_NAV.filter((n) => canSee(n, can))].find((n) => n.key === key);
      if (target) navigate(target.to);
    },
    onStart: (key) => {
      const action = START_ACTIONS.find((a) => a.key === key && can(a.permission));
      if (action) navigate(action.to);
    },
  });

  const name = user?.name || user?.email || "?";
  const role = user ? (ROLE_LABEL[user.role] ?? user.role) : "";
  const searchButton = (mode: LabelMode) => (
    <div className="px-2 pb-2">
      <button
        type="button"
        onClick={() => {
          setDrawerOpen(false);
          setCommandOpen(true);
        }}
        // The name starts with the words on the button, keys included (WCAG 2.5.3).
        aria-label={`Search or jump to ${modKey} K: pages, projects, targets and findings`}
        className={cn(
          "flex h-8 pointer-coarse:h-11 w-full items-center gap-2 rounded-[var(--radius-md)] border border-border bg-surface px-2 text-sm whitespace-nowrap text-fg-subtle transition-colors hover:border-border-strong hover:text-fg-muted",
          LABELS[mode].justify,
        )}
      >
        <Search className="size-3.5 shrink-0" aria-hidden />
        <span className={LABELS[mode].label}>Search or jump to</span>{" "}
        {/* The keys are in the button's name already. The spaces keep the visible
            words apart for tools that read them out of the markup (WCAG 2.5.3). */}
        <span className={LABELS[mode].keys} aria-hidden>
          <Kbd>{modKey}</Kbd> <Kbd>K</Kbd>
        </span>
      </button>
    </div>
  );

  return (
    <div className="grid h-full grid-rows-[minmax(0,1fr)_auto] bg-bg">
      <div
        className={cn(
          "grid min-h-0 grid-cols-[minmax(0,1fr)] md:grid-cols-[56px_minmax(0,1fr)]",
          !collapsed && "lg:grid-cols-[var(--sidebar-w)_minmax(0,1fr)]",
        )}
      >
        {/* ── Sidebar (md and up) ─────────────────────────────── */}
        <aside className="hidden min-h-0 flex-col border-r border-border bg-bg-subtle md:flex">
          <div
            className={cn(
              "flex h-[var(--topbar-h)] shrink-0 items-center justify-center px-3",
              !collapsed && "lg:justify-start",
            )}
          >
            <span className={cn("hidden", !collapsed && "lg:inline-flex")}>
              <Wordmark />
            </span>
            <span className={cn(!collapsed && "lg:hidden")}>
              <LogoMark />
            </span>
          </div>
          {searchButton(sidebarMode)}
          <NavSections items={visible} showAdmin={showAdmin} mode={sidebarMode} counts={counts} />
        </aside>

        {/* ── Main ────────────────────────────────────────────── */}
        <div className="flex min-h-0 min-w-0 flex-col">
          <header className="flex h-[var(--topbar-h)] shrink-0 items-center justify-between gap-3 border-b border-border bg-bg px-2 sm:px-4">
            <div className="flex min-w-0 items-center gap-2">
              <div className="flex md:hidden">
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label="Open menu"
                  aria-expanded={drawerOpen}
                  onClick={() => setDrawerOpen(true)}
                >
                  <Menu />
                </Button>
              </div>
              <div className="hidden lg:flex">
                <Tooltip content={collapsed ? "Expand sidebar  [" : "Collapse sidebar  ["}>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
                    aria-expanded={!collapsed}
                    onClick={toggleSidebar}
                  >
                    {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
                  </Button>
                </Tooltip>
              </div>
              <nav aria-label="Breadcrumb" className="min-w-0 text-sm">
                <ol className="flex min-w-0 items-center gap-1.5">
                  {crumbs.map((c, i) => {
                    const last = i === crumbs.length - 1;
                    // On a phone only the page itself and its parent fit.
                    const narrowHidden = i < crumbs.length - 2 && "hidden sm:flex";
                    return (
                      <Fragment key={i}>
                        {/* Ancestors give way first, so the page's own name stays readable. */}
                        <li className={cn("flex min-w-0 items-center", last ? "shrink" : "shrink-[3]", narrowHidden)}>
                          {last ? (
                            <span aria-current="page" className="truncate font-medium text-fg">
                              {c.label}
                            </span>
                          ) : c.to ? (
                            <Link to={c.to} className="block max-w-24 truncate text-fg-subtle hover:text-fg hover:underline sm:max-w-48">
                              {c.label}
                            </Link>
                          ) : (
                            <span className="text-fg-subtle">{c.label}</span>
                          )}
                        </li>
                        {!last && (
                          <li aria-hidden className={cn("flex shrink-0 items-center", narrowHidden)}>
                            <ChevronRight className="size-3.5 text-fg-subtle" />
                          </li>
                        )}
                      </Fragment>
                    );
                  })}
                </ol>
              </nav>
            </div>

            {/* Who is signed in, top right, with everything about the account. */}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  className="flex shrink-0 items-center gap-2 rounded-[var(--radius-md)] p-1 pointer-coarse:p-2 text-left transition-colors hover:bg-surface-hover data-[state=open]:bg-surface-active sm:pr-2"
                >
                  {/* Named by its content: what it is, then who is signed in as shown (WCAG 2.5.3). */}
                  <span className="sr-only">Account menu: </span>
                  <Avatar name={name} />
                  <span className="hidden min-w-0 sm:block">
                    <span className="block max-w-40 truncate text-sm leading-tight font-medium text-fg">{name}</span>{" "}
                    <span className="block text-xs leading-tight text-fg-subtle">{role}</span>
                  </span>
                  <ChevronDown className="hidden size-3.5 text-fg-subtle sm:block" aria-hidden />
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent side="bottom" align="end" className="w-60">
                <DropdownMenuLabel>Signed in as</DropdownMenuLabel>
                <div className="truncate px-2 pb-1.5 text-sm text-fg">{user?.email}</div>
                <DropdownMenuSeparator />
                <DropdownMenuLabel>Theme</DropdownMenuLabel>
                <DropdownMenuRadioGroup value={theme} onValueChange={(v) => setTheme(v as Theme)}>
                  <DropdownMenuRadioItem value="system">
                    <Monitor /> System
                  </DropdownMenuRadioItem>
                  <DropdownMenuRadioItem value="light">
                    <Sun /> Light
                  </DropdownMenuRadioItem>
                  <DropdownMenuRadioItem value="dark">
                    <Moon /> Dark
                  </DropdownMenuRadioItem>
                </DropdownMenuRadioGroup>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={() => navigate("/account/tokens")}>
                  <KeyRound /> API tokens
                </DropdownMenuItem>
                {/* An SSO-only account has no password here to change, and no second factor of ours. */}
                {user?.has_password && (
                  <DropdownMenuItem onSelect={() => setPasswordOpen(true)}>
                    <LockKeyhole /> Change password
                  </DropdownMenuItem>
                )}
                {user?.has_password && (
                  <DropdownMenuItem onSelect={() => navigate("/account/second-factor")}>
                    <ShieldCheck /> Second factor
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem onSelect={() => navigate("/account/sessions")}>
                  <MonitorSmartphone /> Sessions
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => downloadFrom("/api/auth/personal-data")}>
                  <Download /> What is held about me
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => setHelpOpen(true)} shortcut={<Kbd>?</Kbd>}>
                  <Keyboard /> Keyboard shortcuts
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => navigate("/about")}>
                  <Info /> About RiftScope
                </DropdownMenuItem>
                <DropdownMenuItem destructive onSelect={() => void logout()}>
                  <LogOut /> Sign out
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </header>
          <LicenseBanner />
          <SecondFactorSuggestion />
          <main ref={mainRef} id="main" className="relative min-h-0 flex-1 overflow-y-auto">
            {/* Keyed by path: each page enters fresh (and starts at the top, below). */}
            <div key={location.pathname} className="animate-[rs-page-in_var(--dur-page)_var(--ease-out)]">
              <RouteErrorBoundary>
                {/* Some pages are fetched when first opened (App.tsx). Waiting
                    here keeps the shell on screen, and a page that cannot be
                    fetched ends in the boundary's message, not a blank window. */}
                <Suspense fallback={<LoadingState />}>
                  <Outlet />
                </Suspense>
              </RouteErrorBoundary>
            </div>
          </main>
        </div>
      </div>

      {/* ── The menu on a phone: the same entries, with their names. ── */}
      <DialogPrimitive.Root open={drawerOpen} onOpenChange={setDrawerOpen}>
        <DialogPrimitive.Portal>
          <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-[var(--overlay)] md:hidden" />
          <DialogPrimitive.Content
            aria-describedby={undefined}
            className="fixed inset-y-0 left-0 z-50 flex w-72 max-w-[85vw] flex-col border-r border-border bg-bg-subtle shadow-[var(--shadow-pop)] md:hidden"
          >
            <div className="flex h-[var(--topbar-h)] shrink-0 items-center justify-between px-3">
              <DialogPrimitive.Title asChild>
                <span>
                  <Wordmark />
                  <span className="sr-only">Menu</span>
                </span>
              </DialogPrimitive.Title>
              <DialogPrimitive.Close asChild>
                <Button variant="ghost" size="icon-sm" aria-label="Close menu">
                  <X />
                </Button>
              </DialogPrimitive.Close>
            </div>
            {searchButton("always")}
            <NavSections
              items={visible}
              showAdmin={showAdmin}
              mode="always"
              counts={counts}
              onNavigate={() => setDrawerOpen(false)}
            />
          </DialogPrimitive.Content>
        </DialogPrimitive.Portal>
      </DialogPrimitive.Root>

      <StatusBar />
      <CommandPalette open={commandOpen} onOpenChange={setCommandOpen} />
      <ShortcutsDialog open={helpOpen} onOpenChange={setHelpOpen} />
      <ChangePasswordDialog open={passwordOpen} onOpenChange={setPasswordOpen} />
    </div>
  );
}

/** Findings still needing work that the testers have confirmed: every
 *  unresolved status but "open", which awaits their review. */
function confirmedOpen(summary: FindingSummary | undefined): number | undefined {
  if (!summary) return undefined;
  const unresolved = UNRESOLVED_STATUSES.reduce((n, s) => n + (summary.by_status[s] ?? 0), 0);
  return unresolved - (summary.by_status.open ?? 0);
}
