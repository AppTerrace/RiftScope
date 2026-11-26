import { describe, expect, it } from "vitest";

import { shortDate } from "@/features/home/format";
import type { ScanSchedule } from "@/lib/types_scans";
import { cadenceWords, runsWords, runTimes } from "./schedule";

const DAYS = ["Sundays", "Mondays", "Tuesdays", "Wednesdays", "Thursdays", "Fridays", "Saturdays"];
const pad = (n: number) => String(n).padStart(2, "0");
/** How the reader's own clock shows a UTC moment: the words are in local time. */
const local = (utc: number) => {
  const d = new Date(utc);
  return { day: DAYS[d.getDay()]!, at: `${pad(d.getHours())}:${pad(d.getMinutes())}` };
};

// Thursday 26 November 2026, 10:00 UTC.
const NOW = Date.UTC(2026, 10, 26, 10, 0);
const WEEKLY: Pick<ScanSchedule, "cadence" | "interval_hours" | "time_of_day" | "weekdays"> = {
  cadence: "weekly",
  interval_hours: null,
  time_of_day: "02:00",
  weekdays: [0],
};

describe("a schedule's runs", () => {
  it("fall on the API's days and times, in UTC", () => {
    expect(runTimes(WEEKLY, NOW, Date.UTC(2026, 11, 14, 18, 0))).toEqual([
      Date.UTC(2026, 10, 30, 2, 0),
      Date.UTC(2026, 11, 7, 2, 0),
      Date.UTC(2026, 11, 14, 2, 0),
    ]);
    const daily = { cadence: "daily", interval_hours: null, time_of_day: "09:30", weekdays: null } as const;
    // 09:30 has passed today: the first run is tomorrow's.
    expect(runTimes(daily, NOW, Date.UTC(2026, 10, 29, 0, 0))).toEqual([
      Date.UTC(2026, 10, 27, 9, 30),
      Date.UTC(2026, 10, 28, 9, 30),
    ]);
    const hourly = { cadence: "interval", interval_hours: 6, time_of_day: null, weekdays: null } as const;
    expect(runTimes(hourly, NOW, NOW + 13 * 3600_000)).toEqual([NOW + 6 * 3600_000, NOW + 12 * 3600_000]);
  });

  it("are said in the reader's own time, until the window closes, with how many times", () => {
    const first = local(Date.UTC(2026, 10, 30, 2, 0));
    const end = "2026-12-14T18:00:00Z";
    expect(cadenceWords(WEEKLY, NOW)).toBe(`${first.day} at ${first.at}`);
    expect(runsWords(WEEKLY, end, NOW)).toBe(
      `${first.day} at ${first.at} until ${shortDate(end, NOW)} · unattended, 3 times`,
    );
    expect(runsWords(WEEKLY, "2026-11-27T00:00:00Z", NOW)).toBe(
      `${first.day} at ${first.at} · no run left before the window closes ${shortDate("2026-11-27T00:00:00Z", NOW)}`,
    );
    expect(cadenceWords({ cadence: "interval", interval_hours: 1, time_of_day: null, weekdays: null }, NOW)).toBe(
      "Every hour",
    );
  });
});
