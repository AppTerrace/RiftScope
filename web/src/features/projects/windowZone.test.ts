import { describe, expect, it } from "vitest";

import { instantToWall, momentEcho, timeProblem, wallToInstant, windowFormProblem } from "./windowZone";

const iso = (t: number | null) => (t === null ? null : new Date(t).toISOString());

describe("a window on its zone's clock", () => {
  it("reads a date and a 24-hour time as the moment that zone's clock shows them", () => {
    expect(iso(wallToInstant("Asia/Jakarta", { date: "2027-03-09", time: "09:00" }))).toBe("2027-03-09T02:00:00.000Z");
    expect(iso(wallToInstant("UTC", { date: "2027-03-09", time: "9:05" }))).toBe("2027-03-09T09:05:00.000Z");
    // Summer and winter are an hour apart on the same clock.
    expect(iso(wallToInstant("Europe/Berlin", { date: "2027-01-15", time: "09:00" }))).toBe("2027-01-15T08:00:00.000Z");
    expect(iso(wallToInstant("Europe/Berlin", { date: "2027-07-15", time: "09:00" }))).toBe("2027-07-15T07:00:00.000Z");
  });

  it("reads nothing from what is not a date or a time", () => {
    for (const time of ["", "9", "24:00", "09:60", "9:00 PM", "0900"]) {
      expect(wallToInstant("UTC", { date: "2027-03-09", time })).toBeNull();
    }
    for (const date of ["", "2027-02-31", "09/03/2027"]) {
      expect(wallToInstant("UTC", { date, time: "09:00" })).toBeNull();
    }
  });

  it("goes back to what the clock shows", () => {
    expect(instantToWall("Asia/Jakarta", "2027-03-09T02:00:00Z")).toEqual({ date: "2027-03-09", time: "09:00" });
    // Midnight is 00:00, not 24:00, and a day can differ from UTC's.
    expect(instantToWall("Asia/Jakarta", "2027-03-09T17:00:00Z")).toEqual({ date: "2027-03-10", time: "00:00" });
    expect(instantToWall("America/Los_Angeles", "2027-03-09T02:00:00Z")).toEqual({ date: "2027-03-08", time: "18:00" });
  });

  it("says what a time should look like only once something is typed", () => {
    expect(timeProblem("")).toBeNull();
    expect(timeProblem("17:30")).toBeNull();
    expect(timeProblem("5:30 PM")).toBe("24-hour time, like 09:00");
  });

  it("says the moment in UTC, after the zone's name where it is another zone", () => {
    const at = Date.parse("2027-03-09T02:00:00Z");
    expect(momentEcho("UTC", at)).toBe("2027-03-09 02:00 UTC");
    expect(momentEcho("Asia/Jakarta", at)).toMatch(/^(WIB|GMT\+7) · 2027-03-09 02:00 UTC$/);
    expect(momentEcho("UTC", null)).toBeUndefined();
  });

  it("holds a form back until both ends are moments, in order", () => {
    const w = { timezone: "UTC", start: { date: "2027-03-09", time: "09:00" }, end: { date: "2027-03-09", time: "17:00" } };
    expect(windowFormProblem(w)).toBeNull();
    expect(windowFormProblem({ ...w, end: { date: "2027-03-09", time: "09:00" } })).toBe(
      "The window must close after it opens",
    );
    expect(windowFormProblem({ ...w, end: { date: "2027-03-09", time: "5 PM" } })).toBe(
      "Give the window's dates and times",
    );
  });
});
