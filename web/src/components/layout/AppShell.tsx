import {
  ChevronRight,
  ChevronsUpDown,
  KeyRound,
  Keyboard,
  LockKeyhole,
  LogOut,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Sun,
} from "lucide-react";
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
import { useAuth } from "@/features/auth/useAuth";
import { LicenseBanner } from "@/features/licensing/LicenseBanner";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { GROUPS, NAV, navFor, type NavItem } from "@/lib/nav";
import type { Theme } from "@/lib/theme";
import type { Project } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { useDocumentTitle } from "@/lib/useDocumentTitle";
import { modKey, useHotkeys } from "@/lib/useHotkeys";
import { useTheme } from "@/lib/useTheme";
import { CommandPalette } from "./CommandPalette";
import { RouteErrorBoundary } from "./RouteErrorBoundary";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { StatusBar } from "./StatusBar";

const THEME_ICON = { light: Sun, dark: Moon, system: Monitor } as const;
const SIDEBAR_KEY = "rs-sidebar-collapsed";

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

interface Crumb {
  label: string;
  to?: string;
}

/** The trail to the current page. Project and target pages name the project
 *  and target; they read the same cached queries those pages load, so this
 *  costs no extra request. */
function useBreadcrumbs(pathname: string, current: NavItem | undefined): Crumb[] {
  const projectMatch = useMatch("/projects/:id");
  const targetMatch = useMatch("/projects/:projectId/targets/:targetId");
  const projectId = projectMatch?.params.id;
  const targetId = targetMatch?.params.targetId;
  const project = useQuery({
    queryKey: ["project", projectId],
    queryFn: () => api.get<Project>(`/projects/${projectId}`),
    enabled: !!projectId,
    retry: false,
  });
  const target = useQuery({
    queryKey: ["target", targetId],
    queryFn: () => api.get<TargetRow>(`/targets/${targetId}`),
    enabled: !!targetId,
    retry: false,
  });

  // Account pages are reached from the user menu, not the sidebar.
  if (pathname === "/account/tokens") return [{ label: "Account" }, { label: "API tokens" }];
  if (!current) return [{ label: "RiftScope" }, { label: "Not found" }];
  const crumbs: Crumb[] = [{ label: current.group }];
  if (projectId) {
    crumbs.push({ label: current.label, to: current.to });
    crumbs.push({ label: project.data?.name ?? "Project" });
  } else if (targetId) {
    const t = target.data;
    crumbs.push({ label: current.label, to: current.to });
    crumbs.push({
      label: t?.project_name ?? "Project",
      to: `/projects/${t?.project_id ?? targetMatch.params.projectId}`,
    });
    crumbs.push({ label: t ? t.label || t.hostname : "Target" });
  } else {
    crumbs.push({ label: current.label, to: pathname === current.to ? undefined : current.to });
  }
  return crumbs;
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
  const [collapsed, setCollapsed] = useState(getStoredSidebarCollapsed);
  const toggleSidebar = () =>
    setCollapsed((c) => {
      storeSidebarCollapsed(!c);
      return !c;
    });
  // Below lg the sidebar is always the icon rail; at lg and up it is full width
  // unless collapsed. Spelled out per class so Tailwind still sees the literals.
  const wide = (classes: string) => (collapsed ? "" : classes);

  const visible = NAV.filter((n) => !n.permission || can(n.permission));
  const current = navFor(location.pathname);
  const crumbs = useBreadcrumbs(location.pathname, current);
  // Tab title: most specific first ("Storefront · Q4 Assessment · Projects · RiftScope").
  useDocumentTitle(...crumbs.slice(1).map((c) => c.label).reverse());

  useHotkeys({
    onCommand: () => setCommandOpen((o) => !o),
    onHelp: () => setHelpOpen(true),
    onToggleSidebar: toggleSidebar,
    onGo: (key) => {
      const target = visible.find((n) => n.key === key);
      if (target) navigate(target.to);
    },
  });

  const ThemeIcon = THEME_ICON[theme];
  const nextTheme: Theme = theme === "system" ? "light" : theme === "light" ? "dark" : "system";

  return (
    <div className="grid h-full grid-rows-[minmax(0,1fr)_auto] bg-bg">
      <div
        className={cn(
          "grid min-h-0 grid-cols-[56px_minmax(0,1fr)]",
          wide("lg:grid-cols-[var(--sidebar-w)_minmax(0,1fr)]"),
        )}
      >
        {/* ── Sidebar ─────────────────────────────────────────── */}
        <aside className="flex min-h-0 flex-col border-r border-border bg-bg-subtle">
          <div
            className={cn(
              "flex h-[var(--topbar-h)] shrink-0 items-center justify-center px-3",
              wide("lg:justify-between"),
            )}
          >
            <span className={cn("hidden", wide("lg:inline-flex"))}>
              <Wordmark />
            </span>
            <span className={wide("lg:hidden")}>
              <LogoMark />
            </span>
            <span className={cn("hidden font-mono text-2xs text-fg-subtle", wide("lg:inline"))}>v0.1</span>
          </div>

          <div className="px-2 pb-2">
            <button
              type="button"
              onClick={() => setCommandOpen(true)}
              aria-label="Search pages, projects, targets and findings"
              className={cn(
                "flex h-8 w-full items-center justify-center gap-2 rounded-[var(--radius-md)] border border-border bg-surface px-2 text-sm whitespace-nowrap text-fg-subtle transition-colors hover:border-border-strong hover:text-fg-muted",
                wide("lg:justify-start"),
              )}
            >
              <Search className="size-3.5 shrink-0" aria-hidden />
              <span className={cn("hidden truncate", wide("lg:inline"))}>Search…</span>
              <span className={cn("ml-auto hidden items-center gap-0.5", wide("lg:flex"))}>
                <Kbd>{modKey}</Kbd>
                <Kbd>K</Kbd>
              </span>
            </button>
          </div>

          <nav aria-label="Primary" className="flex-1 overflow-y-auto px-2 pb-3">
            {GROUPS.map((group) => {
              const items = visible.filter((n) => n.group === group);
              if (items.length === 0) return null;
              return (
                <div key={group} className="mt-3 first:mt-1">
                  <div className={cn("label-mono hidden px-2 pb-1", wide("lg:block"))}>{group}</div>
                  <ul className="space-y-px">
                    {items.map((n) => (
                      <li key={n.id}>
                        <Tooltip content={n.label} side="right">
                          <NavLink
                            to={n.to}
                            end={n.to === "/"}
                            className={({ isActive }) =>
                              cn(
                                "group/nav relative flex h-7 items-center justify-center gap-2.5 rounded-[var(--radius-md)] px-2 text-sm",
                                "transition-colors duration-[var(--dur-fast)]",
                                wide("lg:justify-start"),
                                isActive
                                  ? "bg-surface-active font-medium text-fg"
                                  : "text-fg-muted hover:bg-surface-hover hover:text-fg",
                              )
                            }
                          >
                            {({ isActive }) => (
                              <>
                                {isActive && (
                                  <span
                                    aria-hidden
                                    className="absolute top-1.5 bottom-1.5 -left-2 w-[2px] rounded-r bg-accent-line"
                                  />
                                )}
                                <n.icon className="size-4 shrink-0" aria-hidden />
                                <span className={cn("hidden truncate", wide("lg:inline"))}>{n.label}</span>
                                <span className={cn("ml-auto hidden items-center gap-0.5", wide("lg:flex"))}>
                                  {n.phase ? (
                                    <span className="font-mono text-2xs text-fg-subtle group-hover/nav:hidden group-focus-visible/nav:hidden">
                                      {n.phase}
                                    </span>
                                  ) : null}
                                  <span className="hidden items-center gap-0.5 group-hover/nav:flex group-focus-visible/nav:flex">
                                    <Kbd>G</Kbd>
                                    <Kbd>{n.key.toUpperCase()}</Kbd>
                                  </span>
                                </span>
                              </>
                            )}
                          </NavLink>
                        </Tooltip>
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </nav>

          <div className="border-t border-border p-2">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  aria-label="Account menu"
                  className={cn(
                    "flex w-full items-center justify-center gap-2.5 rounded-[var(--radius-md)] p-1.5 text-left transition-colors hover:bg-surface-hover data-[state=open]:bg-surface-active",
                    wide("lg:justify-start"),
                  )}
                >
                  <Avatar name={user?.name || user?.email || "?"} />
                  <span className={cn("hidden min-w-0 flex-1", wide("lg:block"))}>
                    <span className="block truncate text-sm font-medium text-fg">{user?.name || user?.email}</span>
                    <span className="block truncate font-mono text-2xs text-fg-subtle uppercase">{user?.role}</span>
                  </span>
                  <ChevronsUpDown className={cn("hidden size-3.5 text-fg-subtle", wide("lg:block"))} aria-hidden />
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent side="top" align="start" className="w-60">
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
                {/* An SSO-only account has no password here to change. */}
                {user?.has_password && (
                  <DropdownMenuItem onSelect={() => setPasswordOpen(true)}>
                    <LockKeyhole /> Change password
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem onSelect={() => setHelpOpen(true)} shortcut={<Kbd>?</Kbd>}>
                  <Keyboard /> Keyboard shortcuts
                </DropdownMenuItem>
                <DropdownMenuItem destructive onSelect={() => void logout()}>
                  <LogOut /> Sign out
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </aside>

        {/* ── Main ────────────────────────────────────────────── */}
        <div className="flex min-h-0 min-w-0 flex-col">
          <header className="flex h-[var(--topbar-h)] shrink-0 items-center justify-between gap-4 border-b border-border bg-bg px-4">
            <div className="flex min-w-0 items-center gap-2">
              <Tooltip content={collapsed ? "Expand sidebar  [" : "Collapse sidebar  ["}>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  className="hidden lg:inline-flex"
                  aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
                  aria-expanded={!collapsed}
                  onClick={toggleSidebar}
                >
                  {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
                </Button>
              </Tooltip>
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
            <div className="flex items-center gap-1">
              <Tooltip content="Keyboard shortcuts">
                <Button variant="ghost" size="icon-sm" aria-label="Keyboard shortcuts" onClick={() => setHelpOpen(true)}>
                  <Keyboard />
                </Button>
              </Tooltip>
              <Tooltip content={`Theme: ${theme} — switch to ${nextTheme}`}>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label={`Theme: ${theme}. Switch to ${nextTheme}`}
                  onClick={() => setTheme(nextTheme)}
                >
                  <ThemeIcon />
                </Button>
              </Tooltip>
            </div>
          </header>
          <LicenseBanner />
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

      <StatusBar />
      <CommandPalette open={commandOpen} onOpenChange={setCommandOpen} />
      <ShortcutsDialog open={helpOpen} onOpenChange={setHelpOpen} />
      <ChangePasswordDialog open={passwordOpen} onOpenChange={setPasswordOpen} />
    </div>
  );
}
