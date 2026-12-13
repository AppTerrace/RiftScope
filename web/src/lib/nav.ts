import type { LucideIcon } from "lucide-react";
import {
  Bell,
  BrainCircuit,
  Building2,
  Crosshair,
  FileText,
  FolderKanban,
  Hourglass,
  House,
  Inbox,
  Info,
  KeyRound,
  LogIn,
  Plug,
  Radar,
  ScrollText,
  Settings2,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Stamp,
  Stethoscope,
  UsersRound,
} from "lucide-react";

export interface NavItem {
  id: string;
  label: string;
  to: string;
  icon: LucideIcon;
  /** The sidebar section it sits in; "Admin" pages sit in the Admin area's own menu.
   *  "Home" is the unheaded top of the menu: what waits for this person. */
  group: "Home" | "Work" | "Admin";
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

/** Whoever holds one of these sees the Admin entry: each opens one of its pages.
 *  Admin is for administrators and leads; what testers and developers use daily
 *  is in the main menu or on the page it acts on. */
export const ADMIN_PERMISSIONS = [
  "orgs:manage",
  "users:read",
  "audit:read",
  "ai:approve",
  "system:manage",
];

/** The sidebar: what waits for this person first, then the work in the order it
 *  is done: scope, targets, scans, findings, reports. */
export const NAV: NavItem[] = [
  { id: "home", label: "Home", to: "/", icon: House, group: "Home", key: "h",
    description: "What needs you, and how your work stands" },
  { id: "approvals", label: "Approvals", to: "/approvals", icon: Inbox, group: "Home", key: "a",
    permission: ["scans:run", "ai:approve", "targets:verify"],
    description: "Plans, schedules, letters and AI proposals waiting for a decision" },
  { id: "projects", label: "Projects", to: "/projects", icon: FolderKanban, group: "Work",
    key: "p", permission: "projects:read",
    description: "Scoped assessments under signed Rules of Engagement" },
  { id: "targets", label: "Targets", to: "/targets", icon: Crosshair, group: "Work", key: "t",
    permission: "targets:read",
    description: "Every target, and whether it can be scanned now" },
  { id: "scans", label: "Scans", to: "/scans", icon: Radar, group: "Work", key: "s",
    permission: "targets:read",
    description: "Every scan and schedule; the kill switch lives here" },
  { id: "findings", label: "Findings", to: "/findings", icon: ShieldAlert, group: "Work", key: "f",
    permission: "findings:read",
    description: "What was found, and where each finding stands" },
  { id: "reports", label: "Reports", to: "/reports", icon: FileText, group: "Work", key: "r",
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
  { id: "sign-in", label: "Sign-in", to: "/admin/sign-in", icon: LogIn, group: "Admin",
    section: "People", key: "o", permission: "users:manage",
    description: "Single sign-on, roles from its groups, and the second factor" },
  { id: "audit", label: "Audit log", to: "/admin/audit", icon: ScrollText, group: "Admin",
    section: "People", key: "l", permission: "audit:read",
    description: "Append-only record of privileged actions" },
  { id: "scan-configuration", label: "Scan configuration", to: "/admin/scan-configuration",
    icon: SlidersHorizontal, group: "Admin", section: "Scanning", key: "n", permission: "projects:manage",
    description: "The checks, rules, probe lists and approval policy every scan uses" },
  { id: "ai", label: "AI agents", to: "/admin/ai", icon: Sparkles, group: "Admin",
    section: "Scanning", key: "i", permission: "ai:approve",
    description: "What the propose-only agents proposed, and what became of it" },
  { id: "ai-settings", label: "AI settings", to: "/admin/ai-settings", icon: BrainCircuit,
    group: "Admin", section: "Scanning", key: "k", permission: "system:manage",
    description: "Which model answers the AI agents, and its API key" },
  { id: "notifications", label: "Notifications", to: "/admin/notifications", icon: Bell,
    group: "Admin", section: "Scanning", key: "m", permission: "system:manage",
    description: "Webhook and email channels, and the delivery log" },
  { id: "report-identity", label: "Report identity", to: "/admin/report-identity", icon: Stamp,
    group: "Admin", section: "Installation", key: "b", permission: "system:manage",
    description: "The testing firm's name, logo and signatories on every report" },
  { id: "agent-access", label: "Agent access", to: "/admin/agent-access", icon: Plug,
    group: "Admin", section: "Installation", key: "g", permission: "system:manage",
    description: "Whether an assistant may connect, its address and the tools it gets" },
  { id: "retention", label: "Data retention", to: "/admin/retention", icon: Hourglass,
    group: "Admin", section: "Installation", key: "d", permission: "system:manage",
    description: "How long proof, reports, findings and AI logs are kept after a project is closed" },
  { id: "licensing", label: "Licensing & offline", to: "/admin/licensing", icon: KeyRound,
    group: "Admin", section: "Installation", key: "e", permission: "system:manage",
    description: "Signed licenses and offline content bundles" },
  { id: "system-check", label: "System check", to: "/admin/system-check", icon: Stethoscope,
    group: "Admin", section: "Installation", key: "y", permission: "system:manage",
    description: "Whether the scanner, its browser and its engines work on this server" },
];

/** Starting work from anywhere: the command palette's Start group and the N
 *  shortcuts (N then the key). Each opens its page with the dialog open; the
 *  page reads the query parameter (``?new=1`` or ``?add=1``) and opens it. */
export interface StartAction {
  id: string;
  label: string;
  key: string;
  to: string;
  icon: LucideIcon;
  permission: string;
}

export const START_ACTIONS: StartAction[] = [
  { id: "new-scan", label: "New scan…", key: "s", to: "/scans?new=1", icon: Radar, permission: "scans:run" },
  { id: "add-targets", label: "Add targets…", key: "t", to: "/targets?add=1", icon: Crosshair,
    permission: "targets:manage" },
  { id: "new-project", label: "New project…", key: "p", to: "/projects?new=1", icon: FolderKanban,
    permission: "projects:manage" },
  { id: "new-finding", label: "Add a finding by hand…", key: "f", to: "/findings?new=1", icon: ShieldAlert,
    permission: "findings:write" },
  { id: "new-report", label: "Generate a report…", key: "r", to: "/reports?new=1", icon: FileText,
    permission: "reports:generate" },
];

/** About this installation: in the account menu, for everyone. */
export const ABOUT_ENTRY: NavItem = {
  id: "about", label: "About RiftScope", to: "/about", icon: Info, group: "Home", key: "v",
  description: "This installation's version and build",
};

export const GROUPS = ["Home", "Work"] as const;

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

/** A target's page. It has its own address in the Targets section; its project
 *  is named in its header. (The project id is no longer part of the address; the
 *  parameter stays so callers need not change.) */
export function targetPath(_projectId: string, targetId: string): string {
  return `/targets/${targetId}`;
}

/** A scan's page, in the Scans section. */
export function scanPath(scanId: string): string {
  return `/scans/${scanId}`;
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
