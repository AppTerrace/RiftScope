/* When a schedule would run once approved, in words: its cadence in the
   reader's own time, until when, and how many times. The rules are the
   API's (api/app/scanning/schedules.py, `next_run`): a schedule's times are
   kept in UTC; approving it counts the next run from the moment it is
   approved. */
import { fmt, shortDate } from "@/features/home/format";
import type { ScanSchedule } from "@/lib/types_scans";

const HOUR = 3600_000;
const DAY = 24 * HOUR;
/** Enough for an hourly schedule over a long window; past it, "more than". */
const MOST = 5000;

const DAYS_PLURAL = ["Sundays", "Mondays", "Tuesdays", "Wednesdays", "Thursdays", "Fridays", "Saturdays"];

type Cadence = Pick<ScanSchedule, "cadence" | "interval_hours" | "time_of_day" | "weekdays">;

/** The run times after `from` and before `until` (milliseconds), the first
 *  `most` of them. */
export function runTimes(s: Cadence, from: number, until: number, most = MOST): number[] {
  const out: number[] = [];
  if (s.cadence === "interval") {
    const step = (s.interval_hours || 24) * HOUR;
    for (let t = from + step; t < until && out.length < most; t += step) out.push(t);
    return out;
  }
  const [h, m] = (s.time_of_day ?? "00:00").split(":").map(Number);
  const days = s.cadence === "weekly" ? new Set(s.weekdays ?? []) : null;
  const start = new Date(from);
  let day = Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate());
  for (; day < until && out.length < most; day += DAY) {
    const t = day + (h ?? 0) * HOUR + (m ?? 0) * 60_000;
    if (t <= from || t >= until) continue;
    // The API numbers weekdays from Monday (0) to Sunday (6).
    if (days && !days.has((new Date(day).getUTCDay() + 6) % 7)) continue;
    out.push(t);
  }
  return out;
}

const pad = (n: number) => String(n).padStart(2, "0");
const localClock = (t: number) => `${pad(new Date(t).getHours())}:${pad(new Date(t).getMinutes())}`;

/** "Mondays and Thursdays at 03:00", "Daily at 03:30", "Every 6 hours", in
 *  the reader's own time. */
export function cadenceWords(s: Cadence, now: number): string {
  if (s.cadence === "interval") {
    const n = s.interval_hours || 24;
    return n === 1 ? "Every hour" : `Every ${fmt(n)} hours`;
  }
  // A week of runs says which local days and time they fall on.
  const week = runTimes(s, now, now + 8 * DAY, 14);
  const at = week[0] !== undefined ? localClock(week[0]) : (s.time_of_day ?? "");
  if (s.cadence === "daily") return `Daily at ${at}`;
  const days = [...new Set(week.map((t) => new Date(t).getDay()))].sort((a, b) => ((a + 6) % 7) - ((b + 6) % 7));
  const names = days.map((d) => DAYS_PLURAL[d]!);
  const list = names.length <= 1 ? (names[0] ?? "Weekly") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
  return `${list} at ${at}`;
}

/** "Mondays at 02:00 until 14 Dec · unattended, 3 times": when it runs once
 *  approved now, until the project's window closes. */
export function runsWords(s: Cadence, windowEnd: string | null | undefined, now: number): string {
  const cadence = cadenceWords(s, now);
  if (!windowEnd) return `${cadence} · unattended`;
  const end = Date.parse(windowEnd);
  const n = runTimes(s, now, end).length;
  if (n === 0) return `${cadence} · no run left before the window closes ${shortDate(windowEnd, now)}`;
  const times = n >= MOST ? `more than ${fmt(MOST)} times` : n === 1 ? "once" : `${fmt(n)} times`;
  return `${cadence} until ${shortDate(windowEnd, now)} · unattended, ${times}`;
}
