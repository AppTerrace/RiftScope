/* The one way to write a date: "17 Nov 2026, 04:04", on the reader's clock,
   the zone named only when a moment is shown on another clock. */
import { describe, expect, it } from "vitest";

import { dayDate, daySpan, dayTime } from "./format";

const own = Intl.DateTimeFormat().resolvedOptions().timeZone;

describe("dayTime", () => {
  it("writes the day, the short month, the year and the time to the minute", () => {
    const at = new Date(2026, 10, 17, 4, 4, 59); // on the reader's clock
    expect(dayTime(at.toISOString())).toBe("17 Nov 2026, 04:04");
    expect(dayTime(new Date(2027, 0, 2, 23, 5).toISOString())).toBe("2 Jan 2027, 23:05");
  });

  it("names no zone on the reader's own clock, and names another one", () => {
    const iso = "2026-11-17T04:04:00Z";
    expect(dayTime(iso, { timeZone: own })).toBe(dayTime(iso));
    expect(dayTime(iso, { timeZone: own })).not.toMatch(/[A-Z]{3}|GMT/);
    // Fourteen hours ahead of UTC: unlike any reader's clock but there.
    if (own !== "Pacific/Kiritimati") {
      expect(dayTime(iso, { timeZone: "Pacific/Kiritimati" })).toBe("17 Nov 2026, 18:04 GMT+14");
    }
  });

  it("stands in for no moment", () => {
    expect(dayTime(null)).toBe("—");
    expect(dayTime(null, { empty: "Never" })).toBe("Never");
    expect(dayTime("not a date")).toBe("—");
  });
});

describe("dayDate", () => {
  it("writes a bare calendar date as that day, wherever the reader is", () => {
    expect(dayDate("2026-11-17")).toBe("17 Nov 2026");
    expect(dayDate("2027-01-01")).toBe("1 Jan 2027");
  });

  it("writes a moment as its day on the reader's clock", () => {
    expect(dayDate(new Date(2026, 8, 3, 12).toISOString())).toBe("3 Sep 2026");
    expect(dayDate(null)).toBe("—");
  });
});

describe("daySpan", () => {
  it("says the year once where both ends share it", () => {
    expect(daySpan("2027-01-12", "2027-02-06")).toBe("12 Jan – 6 Feb 2027");
    expect(daySpan("2026-12-28", "2027-01-06")).toBe("28 Dec 2026 – 6 Jan 2027");
    expect(daySpan("2027-01-12", "2027-01-12")).toBe("12 Jan 2027");
  });

  it("reads moments on the reader's clock", () => {
    const start = new Date(2026, 10, 26, 9).toISOString();
    const end = new Date(2026, 11, 14, 18).toISOString();
    expect(daySpan(start, end)).toBe("26 Nov – 14 Dec 2026");
  });
});
