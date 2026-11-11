import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { clockTime, formatDuration } from "@/lib/format";
import { ScanWhen } from "./ScanWhen";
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

describe("clockTime", () => {
  it("leaves the date out for today only", () => {
    const today = clockTime(at(30), NOW);
    const earlier = clockTime(at(3 * 24 * 60), NOW);
    expect(today).toMatch(/\d{1,2}:\d{2}/);
    expect(earlier).toContain(today.length > 0 ? "," : "");
    expect(earlier.length).toBeGreaterThan(today.length);
  });
});

describe("scanDurationMs", () => {
  it("is start to finish for a finished run", () => {
    const scan = { status: "completed" as const, created_at: at(200), started_at: at(180), finished_at: at(177, 46) };
    expect(scanDurationMs(scan, NOW)).toBe(134_000);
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
    expect(screen.getByText(/· 2 min 14 s$/)).toBeInTheDocument();
    expect(screen.queryByText(/running/)).not.toBeInTheDocument();
    // The exact start and finish are in the tooltip.
    expect(screen.getByTitle(/^Started .* · finished /)).toBeInTheDocument();
  });

  it("counts up for a run in progress", () => {
    const scan = { status: "running" as const, created_at: at(4), started_at: at(3, 12), finished_at: null };
    const { rerender } = render(<ScanWhen scan={scan} now={NOW} />);
    expect(screen.getByText(/· running 3 min 12 s$/)).toBeInTheDocument();
    rerender(<ScanWhen scan={scan} now={NOW + 5000} />);
    expect(screen.getByText(/· running 3 min 17 s$/)).toBeInTheDocument();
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
