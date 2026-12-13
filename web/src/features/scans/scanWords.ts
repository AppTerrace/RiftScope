/* How the Scans area names things: a target by its name and port, a date as
   "17 Nov 2026, 04:04", the note a plan carries for its approver, and who
   may allow what a project does not. */
import { ROLE_LABEL } from "@/lib/labels";

/** A target by its name, its host name where it has none. */
export const nameOf = (t: { label?: string | null; hostname?: string | null }) => t.label || t.hostname || "";

/** "127.0.0.1:8101", "shop.example": the host of a base URL with its port
 *  where it is not the scheme's own. A range ("10.0.0.0/24") reads as it is. */
export function hostAndPort(baseUrl: string | null | undefined): string {
  if (!baseUrl) return "";
  try {
    const u = new URL(baseUrl);
    return u.host || baseUrl;
  } catch {
    return baseUrl;
  }
}

/** "Patient portal · 127.0.0.1:8101": a target by its name and port, never
 *  only its address — the address alone where it has no name. */
export function targetTitle(t: { label?: string | null; hostname?: string | null; base_url?: string | null }): string {
  const address = hostAndPort(t.base_url) || t.hostname || "";
  const name = nameOf(t);
  return name && name !== address ? `${name} · ${address}` : address || name;
}

const FULL = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
const DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });

/** "17 Nov 2026, 04:04" — one date format for the Scans area. */
export const fullDate = (iso: string | null | undefined, empty = "—") =>
  iso && Number.isFinite(Date.parse(iso)) ? FULL.format(new Date(iso)) : empty;

/** "19 Nov". */
export const shortDay = (iso: string | null | undefined) =>
  iso && Number.isFinite(Date.parse(iso)) ? DAY.format(new Date(iso)) : "";

/** What the person asking said to whoever approves the plan. */
export function requestNote(plan: object | null | undefined): string {
  const note = (plan as { request_note?: unknown } | null | undefined)?.request_note;
  return typeof note === "string" ? note : "";
}

/** Someone on the team as GET /assignees names them. */
export interface Person {
  id: string;
  name: string;
  role: string | null;
}

/** Who may allow what a project does not (record that its Rules of
 *  Engagement cover a port scan, grant destructive testing, move its window):
 *  a Lead or an Admin. The project's person in charge first, where that is
 *  one of them; otherwise its Leads, and its Admins where it has no Lead.
 *  "Daniel Reyes (Lead)", "Ana Ruiz (Lead) or Daniel Reyes (Lead)", and
 *  "a Lead or Admin" where nobody is known. */
export function whoCanAllow(people: readonly Person[] | undefined, inCharge?: string | null): string {
  const deciders = (people ?? []).filter((p) => p.role === "Lead" || p.role === "Admin");
  const named = (p: Person) => `${p.name} (${ROLE_LABEL[p.role ?? ""] ?? p.role})`;
  const pic = inCharge?.trim().toLowerCase();
  const first = pic ? deciders.find((p) => p.name.trim().toLowerCase() === pic) : undefined;
  if (first) return named(first);
  const leads = deciders.filter((p) => p.role === "Lead");
  const pick = (leads.length > 0 ? leads : deciders).slice(0, 2);
  return pick.length > 0 ? pick.map(named).join(" or ") : "a Lead or Admin";
}
