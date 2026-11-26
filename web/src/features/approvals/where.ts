/* Where a decision belongs, as its card names it: the project, the client
   and the authorization window, and a target by host and port. */
import type { LucideIcon } from "lucide-react";
import { Building2, CalendarDays, FolderClosed } from "lucide-react";

import { shortDate } from "@/features/home/format";
import type { Project, Target, TargetType } from "@/lib/types";

/** A project as a card names it. */
export type ProjectRef = Pick<Project, "id" | "name" | "organization_name" | "window_end"> &
  Partial<Pick<Project, "status" | "window_start">>;

/** Where a target answers, by host and port: "127.0.0.1:8101". */
export function hostPort(t: Pick<Target, "base_url" | "hostname"> & { type?: TargetType }): string {
  if (t.type === "network_range" || t.type === "mobile_app") return t.type === "mobile_app" ? t.hostname : t.base_url;
  try {
    return new URL(t.base_url).host || t.hostname;
  } catch {
    return t.base_url || t.hostname;
  }
}

/** The authorization window as a chip says it. */
export function windowState(p: ProjectRef, now: number): { label: string; open: boolean } {
  if (p.status === "closed") return { label: "Project closed", open: false };
  if (p.window_start && now < Date.parse(p.window_start)) {
    return { label: `Window opens ${shortDate(p.window_start, now)}`, open: false };
  }
  if (now < Date.parse(p.window_end)) return { label: `Window closes ${shortDate(p.window_end, now)}`, open: true };
  return { label: `Window closed ${shortDate(p.window_end, now)}`, open: false };
}

export interface ChipSpec {
  icon: LucideIcon;
  label: string;
  /** What it opens. */
  to?: string;
  /** What it names, for a screen reader ("Project", "Client"). */
  title: string;
  danger?: boolean;
}

/** The project, client and window chips of a card. */
export function projectChips(p: ProjectRef | undefined, now: number): ChipSpec[] {
  if (!p) return [];
  const w = p.window_end ? windowState(p, now) : null;
  return [
    { icon: FolderClosed, label: p.name, to: `/projects/${p.id}`, title: "Project" },
    ...(p.organization_name ? [{ icon: Building2, label: p.organization_name, title: "Client" }] : []),
    ...(w ? [{ icon: CalendarDays, label: w.label, title: "Authorization window", danger: !w.open }] : []),
  ];
}

