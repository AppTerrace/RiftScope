/* Time zones, for the one place a person types a wall-clock time the server
   acts on: a schedule's time of day. The browser's own zone data (Intl) does
   the arithmetic; nothing is shipped for it. */

/** The zone the reader's browser is in ("Asia/Jakarta"); "UTC" where it will not say. */
export function browserZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

/** Every zone the browser knows, UTC first, and `also` among them whatever
 *  the browser thinks of it (a schedule keeps the zone it was given). */
export function timeZones(also?: string | null): string[] {
  let known: string[];
  try {
    known = Intl.supportedValuesOf("timeZone");
  } catch {
    known = [];
  }
  const all = new Set<string>(["UTC", ...(also ? [also] : []), browserZone(), ...known]);
  return [...all];
}

function clockIn(zone: string, t: number): number {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: zone,
    hourCycle: "h23",
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
    second: "numeric",
  }).formatToParts(new Date(t));
  const n = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0);
  // What the zone's clock shows at `t`, read as if it were UTC.
  return Date.UTC(n("year"), n("month") - 1, n("day"), n("hour"), n("minute"), n("second"));
}

/** The calendar date `t` falls on in `zone`. `month` counts from 0, as Date does. */
export function dateIn(zone: string, t: number): { year: number; month: number; day: number } {
  const shown = new Date(clockIn(zone, t));
  return { year: shown.getUTCFullYear(), month: shown.getUTCMonth(), day: shown.getUTCDate() };
}

/** The moment (milliseconds) at which `zone`'s clock shows this date and
 *  time. `day` may run past the month's end. A time a change of the clocks
 *  skips is the moment the clock shows next. */
export function zonedTime(zone: string, year: number, month: number, day: number, hour: number, minute: number): number {
  const wall = Date.UTC(year, month, day, hour, minute);
  // The zone's offset at about that moment, then at the moment it gives.
  let t = wall - (clockIn(zone, wall) - wall);
  t = wall - (clockIn(zone, t) - t);
  return t;
}
