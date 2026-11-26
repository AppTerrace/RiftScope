import { describe, expect, it } from "vitest";

import { runTimes } from "@/features/approvals/schedule";
import { dateIn, timeZones, zonedTime } from "./timezones";

const utc = (...p: [number, number, number, number, number]) => Date.UTC(...p);

describe("time zones", () => {
  it("finds the moment a zone's clock shows a time", () => {
    // 02:00 in Jakarta (UTC+7) is 19:00 UTC the day before.
    expect(zonedTime("Asia/Jakarta", 2026, 10, 27, 2, 0)).toBe(utc(2026, 10, 26, 19, 0));
    expect(zonedTime("UTC", 2026, 10, 27, 2, 0)).toBe(utc(2026, 10, 27, 2, 0));
    // A zone that changes its clocks: 09:00 in Berlin, in summer and in winter.
    expect(zonedTime("Europe/Berlin", 2026, 6, 1, 9, 0)).toBe(utc(2026, 6, 1, 7, 0));
    expect(zonedTime("Europe/Berlin", 2026, 11, 1, 9, 0)).toBe(utc(2026, 11, 1, 8, 0));
    // A day past the month's end rolls over.
    expect(zonedTime("UTC", 2026, 10, 31, 0, 0)).toBe(utc(2026, 11, 1, 0, 0));
  });

  it("says which calendar day a moment is in a zone", () => {
    // 20:00 UTC on the 26th is already the 27th in Jakarta.
    expect(dateIn("Asia/Jakarta", utc(2026, 10, 26, 20, 0))).toEqual({ year: 2026, month: 10, day: 27 });
    expect(dateIn("UTC", utc(2026, 10, 26, 20, 0))).toEqual({ year: 2026, month: 10, day: 26 });
  });

  it("lists UTC first and keeps a schedule's own zone in the list", () => {
    const zones = timeZones("Mars/Olympus");
    expect(zones[0]).toBe("UTC");
    expect(zones).toContain("Mars/Olympus");
    expect(new Set(zones).size).toBe(zones.length);
  });

  it("counts a schedule's runs in its own zone, as the API does", () => {
    const from = utc(2026, 10, 26, 0, 0); // a Thursday
    const until = utc(2026, 11, 3, 0, 0);
    // Mondays 02:00 in Jakarta: Sunday 19:00 UTC.
    const weekly = { cadence: "weekly" as const, interval_hours: null, time_of_day: "02:00", weekdays: [0], timezone: "Asia/Jakarta" };
    expect(runTimes(weekly, from, until)).toEqual([utc(2026, 10, 29, 19, 0)]);
    // Without a zone a time is UTC, as it always was.
    const daily = { cadence: "daily" as const, interval_hours: null, time_of_day: "02:00", weekdays: null };
    expect(runTimes(daily, from, utc(2026, 10, 28, 0, 0))).toEqual([utc(2026, 10, 26, 2, 0), utc(2026, 10, 27, 2, 0)]);
  });
});
