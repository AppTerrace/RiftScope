import { relativeTime } from "@/lib/format";
import { SCAN_PROFILE } from "@/lib/labels";
import type { Me, ScanRow, Severity } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

/** Most severe first. */
export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

const numbers = new Intl.NumberFormat();

/** A count as people read it, with thousands separators: "5,000". */
export const fmt = (n: number) => numbers.format(n);

/** "1 scan plan", "3 scan plans". */
export const plural = (n: number, one: string, many = `${one}s`) => `${fmt(n)} ${n === 1 ? one : many}`;

export const capitalize = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** The greeting for the local hour of the day. */
export function greeting(hour: number): string {
  if (hour >= 5 && hour < 12) return "Good morning";
  if (hour >= 12 && hour < 18) return "Good afternoon";
  return "Good evening";
}

/** What to call someone in a greeting: the first word of their name, or the
 *  part of their address before the @ when they have no name. */
export function firstName(user: Pick<Me, "name" | "email">): string {
  const name = user.name.trim();
  if (name) return name.split(/\s+/)[0]!;
  return user.email.split("@")[0] ?? user.email;
}

/** "1 critical, 4 high": the severities present, most severe first. `only`
 *  narrows them to those named, when some are present. */
export function severityWords(counts: Partial<Record<Severity, number>>, only?: readonly Severity[]): string {
  const present = SEVERITIES.filter((s) => (counts[s] ?? 0) > 0);
  const named = only ? present.filter((s) => only.includes(s)) : present;
  return (named.length > 0 ? named : present).map((s) => `${fmt(counts[s] ?? 0)} ${s}`).join(", ");
}

export const total = (counts: Partial<Record<Severity, number>>) =>
  SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/** A day as RiftScope writes it: "24 Nov", with the year when it is not
 *  this one ("12 Jan 2027"). In the reader's own time zone. */
export function shortDate(iso: string, now: number): string {
  const d = new Date(iso);
  const day = `${d.getDate()} ${MONTHS[d.getMonth()]}`;
  return d.getFullYear() === new Date(now).getFullYear() ? day : `${day} ${d.getFullYear()}`;
}

/** "Thu 28 Nov": a day close enough that its weekday helps. */
export const weekdayDate = (iso: string, now: number) => `${WEEKDAYS[new Date(iso).getDay()]} ${shortDate(iso, now)}`;

/** The time of day, "04:04", in the reader's own time zone. */
export function clock(iso: string): string {
  const d = new Date(iso);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

/** A moment as RiftScope writes it: "17 Nov 2026, 04:04". */
export function dayTime(iso: string): string {
  const d = new Date(iso);
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}, ${clock(iso)}`;
}

/** When something happened, for a list of what happened: the time alone
 *  today ("09:41"), the day before it otherwise ("25 Nov, 09:41"). */
export function stamp(iso: string, now: number): string {
  const d = new Date(iso);
  return d.toDateString() === new Date(now).toDateString() ? clock(iso) : `${shortDate(iso, now)}, ${clock(iso)}`;
}

/** A window as a span of days: "17–29 Nov", "28 Nov – 3 Dec", "20 Dec 2026 – 9 Jan 2027". */
export function daySpan(startIso: string, endIso: string, now: number): string {
  const a = new Date(startIso);
  const b = new Date(endIso);
  if (a.getFullYear() !== b.getFullYear()) return `${shortDate(startIso, 0)} – ${shortDate(endIso, 0)}`;
  const year = b.getFullYear() === new Date(now).getFullYear() ? "" : ` ${b.getFullYear()}`;
  if (a.getMonth() === b.getMonth()) return `${a.getDate()}–${b.getDate()} ${MONTHS[b.getMonth()]}${year}`;
  return `${a.getDate()} ${MONTHS[a.getMonth()]} – ${b.getDate()} ${MONTHS[b.getMonth()]}${year}`;
}

const inWordsFormat = new Intl.RelativeTimeFormat(undefined, { numeric: "auto", style: "long" });

/** How far off a moment is, in the unit a person would say it in a
 *  sentence: "in 18 days", "in 5 hours", "20 minutes ago". */
export function inWords(iso: string, now: number): string {
  const ms = Date.parse(iso) - now;
  const hours = ms / 3600_000;
  if (Math.abs(hours) < 1) return inWordsFormat.format(Math.round(ms / 60_000), "minute");
  if (Math.abs(hours) < 48) return inWordsFormat.format(Math.round(hours), "hour");
  return inWordsFormat.format(Math.round(hours / 24), "day");
}

/** When something happened: "40 min. ago" within a day, else its date. */
export function when(iso: string, now: number): string {
  return Math.abs(now - Date.parse(iso)) < 24 * 3600_000 ? relativeTime(iso, now) : shortDate(iso, now);
}

/** A target as a person names it: its label, else its address. */
export const targetName = (t: Pick<TargetRow, "label" | "hostname">) => t.label || t.hostname;

/** What a run is called mid-sentence: "full scan", "pentest round 2". */
export function scanName(s: Pick<ScanRow, "profile" | "pentest_id" | "round">): string {
  if (s.pentest_id && s.round) return `pentest round ${s.round}`;
  return `${SCAN_PROFILE[s.profile].label.toLowerCase()} scan`;
}

/** The statuses of a run that sent something: what "last run" means. */
const RAN = new Set(["running", "completed", "failed", "killed", "awaiting_triage"]);

export const hasRun = (s: Pick<ScanRow, "status" | "started_at">) =>
  RAN.has(s.status) || (s.status === "cancelled" && !!s.started_at);

/** The latest run of each target, from a list of scans. */
export function lastRuns(scans: readonly ScanRow[]): Map<string, ScanRow> {
  const out = new Map<string, ScanRow>();
  const at = (s: ScanRow) => Date.parse(s.started_at ?? s.created_at);
  for (const s of scans) {
    if (!hasRun(s)) continue;
    const seen = out.get(s.target_id);
    if (!seen || at(s) > at(seen)) out.set(s.target_id, s);
  }
  return out;
}

/** A run in a few words: "Full scan · Nov 24", "Pentest round 2 failed · Nov 23". */
export function runLabel(s: ScanRow, now: number): string {
  const name = capitalize(scanName(s));
  if (s.status === "running") return `${name} running`;
  const day = shortDate(s.started_at ?? s.created_at, now);
  if (s.status === "failed") return `${name} failed · ${day}`;
  if (s.status === "killed" || s.status === "cancelled") return `${name} stopped · ${day}`;
  return `${name} · ${day}`;
}
