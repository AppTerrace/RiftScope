import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { dateTime, formatDuration, splitDateTime } from "@/lib/format";
import { fullDate } from "./scanWords";
import { RoundsWhen, ScanWhen } from "./ScanWhen";
import { scanDurationMs } from "./timing";

const NOW = Date.parse("2026-11-11T12:00:00Z");
const at = (minutesAgo: number, seconds = 0) => new Date(NOW - minutesAgo * 60_000 - seconds * 1000).toISOString();

describe("formatDuration", () => {
  it("reads as seconds, minutes and seconds, or hours and minutes", () => {
    expect(formatDuration(0)).toBe("0 s");
    expect(formatDuration(42_400)).toBe("42 s");
    expect(formatDuration(134_000)).toBe("2 min 14 s");
    expect(formatDuration(60_000)).toBe("1 min 00 s");
    expect(formatDuration(3_900_000)).toBe("1 hr 05 min");
  });
});

describe("dateTime", () => {
  it("is a date and a 24-hour time to the minute", () => {
    const text = dateTime("2026-11-11T14:05:59");
    expect(text).toMatch(/2026/);
    expect(text).toMatch(/14:05/);
    expect(text).not.toMatch(/59|PM/);
  });

  it("splits into the date and the time for a narrow cell", () => {
    const [date, time] = splitDateTime("2026-11-11T14:05:00");
    expect(date).toMatch(/2026/);
    expect(date).not.toMatch(/14:05|,$/);
    expect(time).toBe("14:05");
  });

  it("says Never, or what it is told to, for no time", () => {
    expect(dateTime(null)).toBe("Never");
    expect(dateTime(null, "Not yet")).toBe("Not yet");
  });
});

describe("scanDurationMs", () => {
  it("is start to finish for a finished run", () => {
    const scan = { status: "completed" as const, created_at: at(200), started_at: at(180), finished_at: at(177, 46) };
    expect(scanDurationMs(scan, NOW)).toBe(134_000);
  });

  it("rejects invalid intervals and retains a recorded zero", () => {
    const saved = { status: "completed" as const, created_at: at(10), started_at: at(1), finished_at: at(1) };
    expect(scanDurationMs(saved, NOW)).toBe(0);
    expect(scanDurationMs({ ...saved, finished_at: at(2) }, NOW)).toBeNull();
    expect(scanDurationMs({ ...saved, finished_at: "not a time" }, NOW)).toBeNull();
    expect(scanDurationMs({ ...saved, started_at: "not a time" }, NOW)).toBeNull();
    expect(scanDurationMs({ ...saved, finished_at: null }, NOW)).toBeNull();
  });

  it("does not substitute zero for missing durations when summing saved rounds", () => {
    const round = { status: "completed" as const, round: 1, created_at: at(10), started_at: at(1), finished_at: at(1) };
    const { rerender } = render(<RoundsWhen rounds={[round]} now={NOW} />);
    expect(screen.getByText("0 s")).toBeVisible();
    rerender(<RoundsWhen rounds={[round, { ...round, round: 2, finished_at: "bad" }]} now={NOW} />);
    expect(screen.getByText("duration unavailable")).toBeVisible();
    rerender(<ScanWhen scan={{ ...round, finished_at: at(2) }} now={NOW} />);
    expect(screen.getByText("duration unavailable")).toBeVisible();
    rerender(<ScanWhen scan={{ ...round, finished_at: at(0.99) }} now={NOW} />);
    expect(screen.getByText("<1 s")).toBeVisible();
  });

  it("is start to now while it runs", () => {
    const scan = { status: "running" as const, created_at: at(4), started_at: at(3, 12), finished_at: null };
    expect(scanDurationMs(scan, NOW)).toBe(192_000);
  });

  it("is nothing for a run that never started", () => {
    const waiting = { status: "awaiting_approval" as const, created_at: at(10), started_at: null, finished_at: null };
    expect(scanDurationMs(waiting, NOW)).toBeNull();
  });
});

describe("ScanWhen", () => {
  it("says when a finished run started and how long it took", () => {
    render(
      <ScanWhen
        scan={{ status: "completed", created_at: at(200), started_at: at(180), finished_at: at(177, 46) }}
        now={NOW}
      />,
    );
    // One date format: "12 Nov 2026, 09:58".
    expect(screen.getByText(fullDate(at(180)))).toBeInTheDocument();
    expect(fullDate(at(180))).toMatch(/^\d{1,2} [A-Z][a-z]{2} \d{4}, \d\d:\d\d$/);
    expect(screen.getByText("2 min 14 s")).toBeInTheDocument();
    expect(screen.queryByText(/running/)).not.toBeInTheDocument();
    // The exact start and finish are in the tooltip.
    expect(screen.getByTitle(/^Started .* · finished /)).toBeInTheDocument();
  });

  it("counts up for a run in progress", () => {
    const scan = { status: "running" as const, created_at: at(4), started_at: at(3, 12), finished_at: null };
    const { rerender } = render(<ScanWhen scan={scan} now={NOW} />);
    expect(screen.getByText("running 3 min 12 s")).toBeInTheDocument();
    rerender(<ScanWhen scan={scan} now={NOW + 5000} />);
    expect(screen.getByText("running 3 min 17 s")).toBeInTheDocument();
  });

  it("says a run awaiting approval has not started", () => {
    render(
      <ScanWhen
        scan={{ status: "awaiting_approval", created_at: at(10), started_at: null, finished_at: null }}
        now={NOW}
      />,
    );
    expect(screen.getByText("not started")).toBeInTheDocument();
    expect(screen.getByTitle(/^Requested .* · not started$/)).toBeInTheDocument();
  });
});
