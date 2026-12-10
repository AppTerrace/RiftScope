const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto", style: "short" });

const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 24 * 3600],
  ["month", 30 * 24 * 3600],
  ["week", 7 * 24 * 3600],
  ["day", 24 * 3600],
  ["hour", 3600],
  ["minute", 60],
];

export function relativeTime(iso: string | null, now = Date.now()): string {
  if (!iso) return "Never";
  const secs = (new Date(iso).getTime() - now) / 1000;
  if (Math.abs(secs) < 45) return "Just now";
  for (const [unit, size] of STEPS) {
    if (Math.abs(secs) >= size) return rtf.format(Math.round(secs / size), unit);
  }
  return rtf.format(Math.round(secs / 60), "minute");
}

/** When something happened (or will), as a date and a time to the minute,
 *  the one way the app writes a moment: "12 Nov 2026, 14:05" (see
 *  {@link dayTime}). `empty` stands in for no time at all. */
export function dateTime(iso: string | null, empty = "Never"): string {
  return dayTime(iso, { empty });
}

/** The same moment as {@link dateTime}, as [date, time], for a narrow cell
 *  that puts one over the other: ["12 Nov 2026", "14:05"]. */
export function splitDateTime(iso: string): [string, string] {
  const shown = dayTime(iso, { empty: "" });
  const at = shown.lastIndexOf(", ");
  return at < 0 ? [shown, ""] : [shown.slice(0, at), shown.slice(at + 2)];
}

/** A calendar date the API sends bare ("2027-11-12"), as "12 Nov 2027",
 *  that day wherever the reader is (see {@link dayDate}). */
export function calendarDate(iso: string | null, empty = "—"): string {
  return dayDate(iso, empty);
}

export function absoluteTime(iso: string | null): string {
  if (!iso) return "No sign-in recorded";
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}

/** A moment an authorization depends on (a window opening or closing), with
 *  the zone it is shown in: "Nov 12, 2026, 2:05:00 PM GMT+1". Schedules are
 *  set in UTC, so a window's time is never shown without its zone.
 *  `timeZone` is the browser's unless given. */
export function zonedTime(iso: string, timeZone?: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long", timeZone });
}

/** The same moment in UTC, "2026-11-12 13:05 UTC": what the server compares against. */
export function utcTime(iso: string): string {
  return `${new Date(iso).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** The short name of the zone a local date and time is read in on that day
 *  ("CET" in winter, "CEST" in summer; "GMT+1" where the language has no name
 *  for it). A date that cannot be read gives today's. */
export function zoneName(local: string | Date = new Date(), timeZone?: string): string {
  const at = new Date(local);
  const parts = new Intl.DateTimeFormat(undefined, { timeZoneName: "short", timeZone }).formatToParts(
    Number.isNaN(at.getTime()) ? new Date() : at,
  );
  return parts.find((p) => p.type === "timeZoneName")?.value ?? "local time";
}

/** How long something took: "42 s", "2 min 14 s", "1 hr 05 min". */
export function formatDuration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${String(s % 60).padStart(2, "0")} s`;
  return `${Math.floor(m / 60)} hr ${String(m % 60).padStart(2, "0")} min`;
}

export function initials(nameOrEmail: string): string {
  const base = nameOrEmail.includes("@") ? nameOrEmail.split("@")[0]! : nameOrEmail;
  const parts = base.split(/[\s._-]+/).filter(Boolean);
  const chars = parts.length > 1 ? parts[0]![0]! + parts[1]![0]! : base.slice(0, 2);
  return chars.toUpperCase();
}

/** Whether a finding came from host discovery or a port scan. Its endpoint is
 *  then a host, a port of one (`10.0.0.5:22/tcp`) or a range — never a path —
 *  and its param is what the check keys it by (`tcp/22:telnet`, `hosts`), not
 *  a query parameter: it is shown as written, with nothing joined to it. */
export function isNetworkFinding(f: { endpoint: string; param: string }): boolean {
  return !f.endpoint.startsWith("/") && (f.param.startsWith("tcp/") || f.param === "hosts");
}

/** A target's base URL without the default https:// scheme, so IPs and ports read at a glance.
 *  A mobile app's address (android://com.example.app) reads as its package name; a network
 *  range (10.0.0.0/24) has no scheme and reads as it is. */
export function displayAddress(baseUrl: string): string {
  return baseUrl.replace(/^(https|android):\/\//, "");
}

/** Where "now" sits relative to an authorization window, e.g. "opens in 3 days",
 *  "closes in 5 hr." or "closed 2 days ago". `soon` marks a window with under
 *  72 hours left, which is worth flagging. */
export function windowPhase(
  start: string,
  end: string,
  now = Date.now(),
): { phase: "upcoming" | "open" | "closed"; label: string; soon: boolean } {
  const s = Date.parse(start);
  const e = Date.parse(end);
  if (now < s) return { phase: "upcoming", label: `opens ${relativeTime(start, now)}`, soon: false };
  if (now >= e) return { phase: "closed", label: `closed ${relativeTime(end, now)}`, soon: false };
  return { phase: "open", label: `closes ${relativeTime(end, now)}`, soon: e - now < 72 * 3600_000 };
}

/* ── Area B (UX review 2): one way to write a date ─────────────────────────
   "17 Nov 2026, 04:04" in the reader's own time zone; the zone is named only
   when a moment is shown in another one. */

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const partsFormats = new Map<string, Intl.DateTimeFormat>();

/** The calendar day and the time of `at` on the clock of `timeZone` (the
 *  reader's unless given). */
function clock(at: Date, timeZone?: string): { y: number; m: number; d: number; time: string } {
  const key = timeZone ?? "";
  let fmt = partsFormats.get(key);
  if (!fmt) {
    fmt = new Intl.DateTimeFormat("en-US", {
      timeZone,
      year: "numeric",
      month: "numeric",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    });
    partsFormats.set(key, fmt);
  }
  const parts = fmt.formatToParts(at);
  const get = (type: Intl.DateTimeFormatPartTypes) => parts.find((p) => p.type === type)?.value ?? "";
  return { y: Number(get("year")), m: Number(get("month")), d: Number(get("day")), time: `${get("hour")}:${get("minute")}` };
}

/** A bare calendar date the API sends ("2026-11-17"), read as that day
 *  wherever the reader is; anything else as a moment. */
function calendarParts(iso: string, timeZone?: string): { y: number; m: number; d: number } | null {
  const bare = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso);
  if (bare) return { y: Number(bare[1]), m: Number(bare[2]), d: Number(bare[3]) };
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? null : clock(at, timeZone);
}

/** A moment as "17 Nov 2026, 04:04", on the reader's clock. Given another
 *  `timeZone`, on that clock, and named: "17 Nov 2026, 03:04 UTC". */
export function dayTime(iso: string | null, { timeZone, empty = "—" }: { timeZone?: string; empty?: string } = {}): string {
  if (!iso) return empty;
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return empty;
  const shown = clock(at, timeZone);
  // Named only where that clock reads otherwise than the reader's at that moment.
  const own = timeZone ? clock(at) : shown;
  const zone = shown.time !== own.time || shown.d !== own.d ? ` ${zoneName(at, timeZone)}` : "";
  return `${shown.d} ${MONTHS[shown.m - 1]} ${shown.y}, ${shown.time}${zone}`;
}

/** A moment on the clock of `timeZone`, the zone always named, whoever
 *  reads it: "9 Mar 2027, 09:00 WIB". For a time people agreed on in that zone. */
export function dayTimeIn(iso: string, timeZone = "UTC"): string {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return "—";
  const shown = clock(at, timeZone);
  return `${shown.d} ${MONTHS[shown.m - 1]} ${shown.y}, ${shown.time} ${zoneName(at, timeZone)}`;
}

/** A day as "17 Nov 2026": a bare calendar date ("2026-11-17") as it is, a
 *  moment on the reader's clock. */
export function dayDate(iso: string | null, empty = "—"): string {
  const p = iso ? calendarParts(iso) : null;
  return p ? `${p.d} ${MONTHS[p.m - 1]} ${p.y}` : empty;
}

/** The days from `start` to `end`, the year said once where both share it
 *  (the days of `timeZone`'s calendar when given, else the reader's):
 *  "12 Jan – 6 Feb 2027", "28 Dec 2026 – 6 Jan 2027", "12 Jan 2027". */
export function daySpan(start: string, end: string, timeZone?: string): string {
  const a = calendarParts(start, timeZone);
  const b = calendarParts(end, timeZone);
  if (!a || !b) return `${dayDate(start)} – ${dayDate(end)}`;
  const day = (p: { y: number; m: number; d: number }) => `${p.d} ${MONTHS[p.m - 1]} ${p.y}`;
  if (a.y === b.y && a.m === b.m && a.d === b.d) return day(b);
  if (a.y === b.y) return `${a.d} ${MONTHS[a.m - 1]} – ${day(b)}`;
  return `${day(a)} – ${day(b)}`;
}
