import { describe, expect, it } from "vitest";

import { relativeTime } from "./format";
import { score } from "./fuzzy";
import { NAV, navFor } from "./nav";

describe("score (command palette matching)", () => {
  it("ranks prefix over substring over subsequence", () => {
    expect(score("us", "Users")).toBeGreaterThan(score("se", "Users"));
    expect(score("se", "Users")).toBeGreaterThan(score("urs", "Users"));
  });
  it("returns -1 when there is no match", () => {
    expect(score("xyz", "Users")).toBe(-1);
  });
  it("matches everything for an empty query", () => {
    expect(score("", "Anything")).toBe(0);
  });
});

describe("relativeTime", () => {
  const now = Date.parse("2026-10-27T12:00:00Z");
  it("handles missing timestamps", () => {
    expect(relativeTime(null, now)).toBe("Never");
  });
  it("says just now for recent events", () => {
    expect(relativeTime("2026-10-27T11:59:40Z", now)).toBe("Just now");
  });
  it("formats past durations", () => {
    expect(relativeTime("2026-10-27T09:00:00Z", now)).toMatch(/3 hr/);
  });
});

describe("nav", () => {
  it("has unique chord keys", () => {
    const keys = NAV.map((n) => n.key);
    expect(new Set(keys).size).toBe(keys.length);
  });
  it("resolves nested paths to their section", () => {
    expect(navFor("/users")?.id).toBe("users");
    expect(navFor("/")?.id).toBe("overview");
    expect(navFor("/nope")).toBeUndefined();
  });
});
