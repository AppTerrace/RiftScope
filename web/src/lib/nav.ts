import type { LucideIcon } from "lucide-react";
import {
  Bell,
  BookOpen,
  BrainCircuit,
  Building2,
  Component,
  Crosshair,
  FolderKanban,
  ShieldAlert,
  Gauge,
  KeyRound,
  ScrollText,
  Radar,
  Smartphone,
  Sparkles,
  SlidersHorizontal,
  UsersRound,
} from "lucide-react";

export interface NavItem {
  id: string;
  label: string;
  to: string;
  icon: LucideIcon;
  group: "Workspace" | "Assess" | "Govern" | "System";
  /** Second key of the `g` chord, e.g. "u" → press g then u. */
  key: string;
  permission?: string;
  /** Not built yet: shows the phase it lands in. */
  phase?: string;
  description: string;
}

export const NAV: NavItem[] = [
  { id: "overview", label: "Overview", to: "/", icon: Gauge, group: "Workspace", key: "o",
    description: "Readiness and your access" },
  { id: "projects", label: "Projects", to: "/projects", icon: FolderKanban, group: "Assess",
    key: "p", permission: "projects:read",
    description: "Scoped assessments under signed Rules of Engagement" },
  { id: "targets", label: "Targets", to: "/targets", icon: Crosshair, group: "Assess", key: "t",
    permission: "targets:read",
    description: "Ownership-verified assets inside an authorization window" },
  { id: "findings", label: "Findings", to: "/findings", icon: ShieldAlert, group: "Assess", key: "f",
    permission: "findings:read",
    description: "Triage, rate and drive findings to closed" },
  { id: "scans", label: "Scans", to: "/scans", icon: Radar, group: "Assess", key: "s",
    permission: "targets:read",
    description: "Plan, approve and track scans; the kill switch lives here" },
  { id: "mobile", label: "Mobile apps", to: "/mobile", icon: Smartphone, group: "Assess", key: "b",
    permission: "targets:read",
    description: "Static analysis of the Android apps (APK) behind your targets" },
  { id: "resolutions", label: "Resolutions", to: "/resolutions", icon: BookOpen, group: "Assess",
    key: "r", permission: "findings:read",
    description: "Remediation guidance keyed by CWE × stack" },
  { id: "suppressions", label: "False-positive rules", to: "/suppressions", icon: BrainCircuit,
    group: "Assess", key: "x", permission: "findings:triage",
    description: "What is already known to be a false alarm, per organization" },
  { id: "organizations", label: "Organizations", to: "/organizations", icon: Building2,
    group: "Govern", key: "c", permission: "orgs:manage",
    description: "Client organizations you assess for" },
  { id: "audit", label: "Audit log", to: "/audit", icon: ScrollText, group: "Govern", key: "a",
    permission: "audit:read", description: "Append-only record of privileged actions" },
  { id: "users", label: "Users", to: "/users", icon: UsersRound, group: "Govern", key: "u",
    permission: "users:read", description: "Team members, roles and access" },
  { id: "scan-configuration", label: "Scan configuration", to: "/system/scan-configuration",
    icon: SlidersHorizontal, group: "System", key: "n", permission: "scans:run",
    description: "Edit the checks, rules and probe lists every scan uses" },
  { id: "ai", label: "AI Console", to: "/system/ai", icon: Sparkles, group: "System",
    key: "i", permission: "ai:propose",
    description: "Propose-only agents; review and approve suggestions" },
  { id: "offline", label: "Licensing & Offline", to: "/system/offline", icon: KeyRound, group: "System",
    key: "l", permission: "system:manage",
    description: "Signed licenses and offline content bundles" },
  { id: "notifications", label: "Notifications", to: "/system/notifications", icon: Bell, group: "System",
    key: "m", permission: "system:manage",
    description: "Webhook and email channels, and the delivery log" },
  { id: "gallery", label: "Design system", to: "/gallery", icon: Component, group: "System",
    key: "d", description: "Tokens and base components" },
];

export const GROUPS = ["Workspace", "Assess", "Govern", "System"] as const;

export function navFor(pathname: string): NavItem | undefined {
  if (pathname === "/") return NAV[0];
  return NAV.find((n) => n.to !== "/" && pathname.startsWith(n.to));
}

/** The target page: one target's workspace inside its project. */
export function targetPath(projectId: string, targetId: string): string {
  return `/projects/${projectId}/targets/${targetId}`;
}

/** Where to land after signing in: the page the guard bounced them from, if it
 *  is one of ours (never an absolute or protocol-relative URL). */
export function returnPath(state: unknown): string {
  const from = (state as { from?: unknown } | null)?.from;
  return typeof from === "string" && from.startsWith("/") && !from.startsWith("//") && !from.startsWith("/login")
    ? from
    : "/";
}
