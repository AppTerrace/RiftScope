import { describe, expect, it } from "vitest";

import { crawlLimits } from "./crawlLimits";

const SETTINGS = {
  crawl_max_pages: 30,
  crawl_max_depth: 2,
  crawl_max_pages_passive: 20,
  crawl_max_depth_passive: 1,
  crawl_max_pages_thorough: 100,
  crawl_max_depth_thorough: 3,
};

describe("crawlLimits", () => {
  it("gives each intensity its own page cap and depth", () => {
    expect(crawlLimits(SETTINGS, "passive")).toEqual({ pages: 20, depth: 1 });
    expect(crawlLimits(SETTINGS, "active")).toEqual({ pages: 30, depth: 2 });
    expect(crawlLimits(SETTINGS, "safe")).toEqual({ pages: 30, depth: 2 });
    expect(crawlLimits(SETTINGS, "thorough")).toEqual({ pages: 100, depth: 3 });
  });

  it("reads the one pair for every intensity where a server names no other", () => {
    const old = { crawl_max_pages: 12, crawl_max_depth: 1 };
    expect(crawlLimits(old, "passive")).toEqual({ pages: 12, depth: 1 });
    expect(crawlLimits(old, "thorough")).toEqual({ pages: 12, depth: 1 });
  });
});
