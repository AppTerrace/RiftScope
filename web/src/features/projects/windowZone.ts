/* A project's window on the clock of the project's time zone: what a person
   types ("2027-03-09", "09:00", Asia/Jakarta) to the moment the server
   compares against, and back. Pure functions. */
import { utcTime, zoneName } from "@/lib/format";
import { zonedTime } from "@/lib/timezones";

/** A date and a time of day as typed, on some zone's clock. */
export type Wall = { date: string; time: string };

const pad = (n: number) => String(n).padStart(2, "0");

/** The moment (milliseconds) a zone's clock shows this date and 24-hour
 *  time; null while either is unfinished or is not a date or a time. */
export function wallToInstant(zone: string, wall: Wall): number | null {
  const d = /^(\d{4})-(\d{2})-(\d{2})$/.exec(wall.date);
  const t = /^([01]?\d|2[0-3]):([0-5]\d)$/.exec(wall.time.trim());
  if (!d || !t) return null;
  const [year, month, day] = [Number(d[1]), Number(d[2]), Number(d[3])];
  // 31 February is not a day: Date would quietly make it 3 March.
  const real = new Date(Date.UTC(year, month - 1, day));
  if (real.getUTCMonth() !== month - 1 || real.getUTCDate() !== day) return null;
  try {
    const at = zonedTime(zone, year, month - 1, day, Number(t[1]), Number(t[2]));
    return Number.isNaN(at) ? null : at;
  } catch {
    return null;
  }
}

/** What a zone's clock shows at a moment, as the two fields hold it. */
export function instantToWall(zone: string, at: number | string): Wall {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: zone,
    hourCycle: "h23",
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
  }).formatToParts(new Date(at));
  const n = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0);
  return { date: `${n("year")}-${pad(n("month"))}-${pad(n("day"))}`, time: `${pad(n("hour"))}:${pad(n("minute"))}` };
}

/** What is wrong with a time as typed; null while it is empty or right. */
export function timeProblem(time: string): string | null {
  return !time.trim() || /^([01]?\d|2[0-3]):([0-5]\d)$/.test(time.trim()) ? null : "24-hour time, like 09:00";
}

/** A moment under its field: the zone's short name, and the same moment in
 *  UTC, which is what the server compares against. "WIB · 2027-03-09 02:00 UTC" */
export function momentEcho(zone: string, at: number | null): string | undefined {
  if (at === null) return undefined;
  const name = zoneName(new Date(at), zone);
  return name === "UTC" ? utcTime(new Date(at).toISOString()) : `${name} · ${utcTime(new Date(at).toISOString())}`;
}

/** The window as a form holds it: the zone it was agreed in, and what that
 *  zone's clock shows when it opens and when it closes. */
export type WindowForm = { timezone: string; start: Wall; end: Wall };

/** The two moments of a window form; null for one that is not finished. */
export function windowInstants(w: WindowForm): { start: number | null; end: number | null } {
  return { start: wallToInstant(w.timezone, w.start), end: wallToInstant(w.timezone, w.end) };
}

/** What stops a window form from being sent; null when nothing does. */
export function windowFormProblem(w: WindowForm): string | null {
  const { start, end } = windowInstants(w);
  if (start === null || end === null) return "Give the window's dates and times";
  return end <= start ? "The window must close after it opens" : null;
}
