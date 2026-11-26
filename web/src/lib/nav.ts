import type { LucideIcon } from "lucide-react";
import {
  Bell,
  Building2,
  Crosshair,
  FileText,
  FolderKanban,
  House,
  Inbox,
  Info,
  KeyRound,
  Radar,
  ScrollText,
  Settings2,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  UsersRound,
} from "lucide-react";

export interface NavItem {
  id: string;
  label: string;
  to: string;
  icon: LucideIcon;
  /** The sidebar section it sits in; "Admin" pages sit in the Admin area's own menu. */
  group: "Home" | "Work" | "Decide" | "Admin";
  /** Second key of the `g` chord, e.g. "u" → press g then u. */
  key: string;
  /** Shown to whoever holds this permission — or, given a list, any of them. */
  permission?: string | string[];
  /** Not built yet: shows the phase it lands in. */
  phase?: string;
  description: string;
  /** In the Admin area's menu: the heading it sits under. */
  section?: "People" | "Scanning" | "Installation";
}

/** Whoever holds one of these sees the Admin entry: each opens one of its pages. */
export const ADMIN_PERMISSIONS = [
  "orgs:manage",
  "users:read",
  "audit:read",
  "scans:run",
  "ai:propose",
  "system:manage",
];

/** The sidebar: the daily work, then what waits for a decision. */
export const NAV: NavItem[] = [
  { id: "home", label: "Home", to: "/", icon: House, group: "Home", key: "h",
    description: "What needs you, your targets and closing windows" },
  { id: "projects", label: "Projects", to: "/projects", icon: FolderKanban, group: "Work",
    key: "p", permission: "projects:read",
    description: "Scoped assessments under signed Rules of Engagement" },
  { id: "targets", label: "Targets", to: "/targets", icon: Crosshair, group: "Work", key: "t",
    permission: "targets:read",
    description: "Every target, and whether it can be scanned now" },
  { id: "scans", label: "Scans", to: "/scans", icon: Radar, group: "Work", key: "s",
    permission: "targets:read",
    description: "Plan, approve and follow scans; the kill switch lives here" },
  { id: "findings", label: "Findings", to: "/findings", icon: ShieldAlert, group: "Work", key: "f",
    permission: "findings:read",
    description: "Triage findings and drive them to closed" },
  { id: "approvals", label: "Approvals", to: "/approvals", icon: Inbox, group: "Decide", key: "a",
    permission: ["scans:run", "ai:approve"],
    description: "Scan plans, pentest rounds and AI proposals waiting for a person" },
  { id: "reports", label: "Reports", to: "/reports", icon: FileText, group: "Decide", key: "r",
    permission: "reports:read",
    description: "Reports of every project you can see" },
];

/** The one sidebar entry for every page that administers the installation. */
export const ADMIN_ENTRY: NavItem = {
  id: "admin", label: "Admin", to: "/admin", icon: Settings2, group: "Admin", key: "x",
  permission: ADMIN_PERMISSIONS,
  description: "Users, organizations, audit log, scan configuration, AI agents, notifications, licensing",
};

/** The Admin area's own menu. */
export const ADMIN_NAV: NavItem[] = [
  { ...ADMIN_ENTRY, id: "admin-overview", label: "Overview",
    description: "How this installation stands, area by area" },
  { id: "organizations", label: "Organizations", to: "/admin/organizations", icon: Building2,
    group: "Admin", section: "People", key: "c", permission: "orgs:manage",
    description: "Client organizations you assess for" },
  { id: "users", label: "Users", to: "/admin/users", icon: UsersRound, group: "Admin",
    section: "People", key: "u", permission: "users:read",
    description: "Team members, roles and access" },
  { id: "audit", label: "Audit log", to: "/admin/audit", icon: ScrollText, group: "Admin",
    section: "People", key: "l", permission: "audit:read",
    description: "Append-only record of privileged actions" },
  { id: "scan-configuration", label: "Scan configuration", to: "/admin/scan-configuration",
    icon: SlidersHorizontal, group: "Admin", section: "Scanning", key: "n", permission: "scans:run",
    description: "The checks, rules and probe lists every scan uses" },
  { id: "ai", label: "AI agents", to: "/admin/ai", icon: Sparkles, group: "Admin",
    section: "Scanning", key: "i", permission: "ai:propose",
    description: "Propose-only agents and what their proposals came to" },
  { id: "notifications", label: "Notifications", to: "/admin/notifications", icon: Bell,
    group: "Admin", section: "Scanning", key: "m", permission: "system:manage",
    description: "Webhook and email channels, and the delivery log" },
  { id: "licensing", label: "Licensing & offline", to: "/admin/licensing", icon: KeyRound,
    group: "Admin", section: "Installation", key: "e", permission: "system:manage",
    description: "Signed licenses and offline content bundles" },
  { id: "about", label: "About", to: "/admin/about", icon: Info, group: "Admin",
    section: "Installation", key: "v", permission: ADMIN_PERMISSIONS,
    description: "This installation's version, and the design system" },
];

export const GROUPS = ["Home", "Work", "Decide"] as const;

/** Whether `can` lets its holder see `item`. */
export function canSee(item: Pick<NavItem, "permission">, can: (permission: string) => boolean): boolean {
  const p = item.permission;
  if (!p) return true;
  return Array.isArray(p) ? p.some((one) => can(one)) : can(p);
}

/** The sidebar entry a path belongs to: Admin for every page of the Admin area. */
export function navFor(pathname: string): NavItem | undefined {
  if (pathname === "/") return NAV[0];
  if (pathname === "/admin" || pathname.startsWith("/admin/")) return ADMIN_ENTRY;
  return NAV.find((n) => n.to !== "/" && (pathname === n.to || pathname.startsWith(`${n.to}/`)));
}

/** The Admin area's page a path is on. */
export function adminNavFor(pathname: string): NavItem | undefined {
  if (pathname === "/admin") return ADMIN_NAV[0];
  return ADMIN_NAV.slice(1).find((n) => pathname === n.to || pathname.startsWith(`${n.to}/`));
}

/** The target page: one target's workspace inside its project. */
export function targetPath(projectId: string, targetId: string): string {
  return `/projects/${projectId}/targets/${targetId}`;
}

/** `path` if it is a page of this app, else null: it starts with one "/" (so
 *  it has no scheme and no host of its own, as "//evil.example" or
 *  "/\evil.example" would), carries no control character, and is not the
 *  sign-in page itself. Anything that decides where to send someone after
 *  signing in goes through this, so none of it can be made to leave the app. */
export function inAppPath(path: unknown): string | null {
  if (typeof path !== "string" || !path.startsWith("/")) return null;
  // A browser reads a backslash in a URL as "/", and drops tabs and newlines.
  // eslint-disable-next-line no-control-regex
  if (/^\/[/\\]/.test(path) || /[\u0000-\u001f\u007f]/.test(path)) return null;
  if (path.startsWith("/login")) return null;
  return path;
}

/** Where to land after signing in: the page the guard bounced them from, if it
 *  is one of ours (never an absolute or protocol-relative URL). */
export function returnPath(state: unknown): string {
  return inAppPath((state as { from?: unknown } | null)?.from) ?? "/";
}

const SSO_RETURN_KEY = "rs-sso-return";

/** Single sign-on leaves the app and comes back to "/" with the router's
 *  state gone. Before leaving, the page that asked for the sign-in is kept
 *  for this tab; {@link takeSsoReturn} picks it up on the way back. */
export function stashSsoReturn(state: unknown): void {
  const path = returnPath(state);
  // "/" is where they land anyway; it must not replace a page kept earlier.
  if (path === "/") return;
  try {
    sessionStorage.setItem(SSO_RETURN_KEY, path);
  } catch {
    /* storage may be unavailable (private mode, sandboxed frames) */
  }
}

/** The page kept by {@link stashSsoReturn}, once: it is forgotten as it is
 *  read. Checked again on the way out, since storage is not to be trusted. */
export function takeSsoReturn(): string | null {
  try {
    const path = sessionStorage.getItem(SSO_RETURN_KEY);
    sessionStorage.removeItem(SSO_RETURN_KEY);
    return inAppPath(path);
  } catch {
    return null;
  }
}
