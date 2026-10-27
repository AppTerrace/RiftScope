import {
  Building2,
  ClipboardList,
  LayoutDashboard,
  LogOut,
  Palette,
  ScrollText,
  ShieldCheck,
  Target,
  Users,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { NavLink, Outlet } from "react-router-dom";

import { Badge } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import { ThemeToggle } from "./ThemeToggle";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  permission?: string;
}

const NAV: NavItem[] = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/engagements", label: "Engagements", icon: ClipboardList, permission: "engagements:read" },
  { to: "/targets", label: "Targets", icon: Target, permission: "targets:read" },
  { to: "/organizations", label: "Organizations", icon: Building2, permission: "orgs:manage" },
  { to: "/audit", label: "Audit log", icon: ScrollText, permission: "audit:read" },
  { to: "/users", label: "Users", icon: Users, permission: "users:read" },
  { to: "/gallery", label: "Design system", icon: Palette },
];

export function AppShell() {
  const { user, can, logout } = useAuth();

  return (
    <div className="grid h-full grid-cols-[220px_1fr] bg-bg">
      <aside className="flex flex-col border-r border-border bg-bg-subtle">
        <div className="flex h-12 items-center gap-2 border-b border-border px-3">
          <div className="grid size-6 place-items-center rounded-[var(--radius-sm)] bg-accent text-accent-fg">
            <ShieldCheck className="size-4" />
          </div>
          <span className="text-sm font-semibold text-fg">RiftScope</span>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto p-2">
          {NAV.filter((i) => !i.permission || can(i.permission)).map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-[var(--radius-md)] px-2.5 py-1.5 text-sm transition-colors",
                  isActive
                    ? "bg-surface-active font-medium text-fg"
                    : "text-fg-muted hover:bg-surface-hover hover:text-fg",
                )
              }
            >
              <Icon className="size-4 shrink-0" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-border p-2">
          <div className="flex items-center gap-2 rounded-[var(--radius-md)] px-2 py-1.5">
            <div className="grid size-7 shrink-0 place-items-center rounded-full bg-surface-active text-xs font-medium text-fg-muted">
              {(user?.name || user?.email || "?").slice(0, 2).toUpperCase()}
            </div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-medium text-fg">{user?.name || user?.email}</p>
              <p className="truncate text-xs text-fg-subtle">{user?.role}</p>
            </div>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex h-12 shrink-0 items-center justify-between border-b border-border bg-surface px-4">
          <Badge tone="accent">
            <ShieldCheck className="size-3" />
            Authorized engagements only
          </Badge>
          <div className="flex items-center gap-1">
            <ThemeToggle />
            <button
              onClick={() => void logout()}
              className="inline-flex items-center gap-1.5 rounded-[var(--radius-md)] px-2 py-1 text-sm text-fg-muted hover:bg-surface-hover hover:text-fg"
            >
              <LogOut className="size-4" />
              Sign out
            </button>
          </div>
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
