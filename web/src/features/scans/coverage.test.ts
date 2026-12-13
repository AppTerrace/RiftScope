import { describe, expect, it } from "vitest";

import { checkState, coverageRows, summarizeCoverage, type CoverageEntry } from "./coverage";

describe("saved check coverage", () => {
  it("counts each distinct planned or recorded check once, including missing results", () => {
    const saved = { available: true, complete: true, detail: "", findings: 0 };
    const rows = coverageRows({
      engines: { crawl: saved, current: saved, extra: { ...saved, partial: true }, " ": saved },
      plan: { test_classes: ["current", "crawl", "current", " "], destructive_classes: ["missing"] },
      test_classes: ["legacy", "current", "constructor"],
    });
    expect(rows.map(({ tc }) => tc)).toEqual(["crawl", "current", "missing", "legacy", "constructor", "extra"]);
    expect(summarizeCoverage(rows.map(({ c }) => checkState(c)))).toEqual({
      total: 6, done: 2, others: [{ state: "partial", n: 1 }, { state: "not_run", n: 3 }],
    });
  });

  it("includes checks flagged separately in older plans", () => {
    const rows = coverageRows({ engines: {}, plan: { crawl: true, model_requests: true } });
    expect(rows.map(({ tc, c }) => [tc, checkState(c)])).toEqual([["crawl", "not_run"], ["model_requests", "not_run"]]);
  });

  it.each([
    [undefined, "not_run"], [null, "unknown"], [[], "unknown"], [{}, "unknown"],
    [{ available: true }, "unknown"], [{ complete: true }, "unknown"],
    [{ available: "yes", complete: true }, "unknown"], [{ failed: true, partial: null }, "unknown"],
    [{ available: false, failed: true }, "unavailable"], [{ failed: true, partial: true }, "failed"],
    [{ partial: true }, "partial"], [{ complete: false, detail: "  STOPPED early" }, "stopped"],
    [{ complete: false, detail: "Not run today" }, "not_run"],
    [{ complete: false, detail: "Not running" }, "incomplete"],
    [{ available: true, complete: true }, "done"],
  ])("classifies %j as %s", (value, state) => {
    expect(checkState(value as CoverageEntry | undefined)).toBe(state);
  });
});
