import { describe, expect, it } from "vitest";

import { csvCell, toCsv } from "./csv";
import { displayAddress, isNetworkFinding, relativeTime, utcTime, windowPhase, zonedTime, zoneName } from "./format";
import { score } from "./fuzzy";
import { BASELINE_TEST_CLASSES, summarizeAuditDetails, TARGET_TYPE, TEST_CLASS } from "./labels";
import { adminNavFor, canSee, inAppPath, NAV, navFor, returnPath, stashSsoReturn, takeSsoReturn } from "./nav";
import { pageNumbers } from "./usePagination";
import { oneOf } from "./useQueryState";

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

describe("a time an authorization depends on", () => {
  const opens = "2026-11-12T13:05:00Z";
  it("is shown with the zone it is in", () => {
    expect(zonedTime(opens, "Europe/Berlin")).toMatch(/:05.*(CET|GMT\+1)/);
    expect(zonedTime(opens, "America/New_York")).toMatch(/:05.*(EST|GMT-5)/);
    expect(zonedTime(opens, "UTC")).toMatch(/:05.*UTC/);
  });
  it("has one UTC form, whatever the browser's zone", () => {
    expect(utcTime(opens)).toBe("2026-11-12 13:05 UTC");
    expect(utcTime("2026-11-12T14:05:00+01:00")).toBe("2026-11-12 13:05 UTC");
  });
  it("names the zone of the day in question, across a clock change", () => {
    expect(zoneName(new Date("2026-01-15T12:00:00Z"), "Europe/Berlin")).toMatch(/^(CET|GMT\+1)$/);
    expect(zoneName(new Date("2026-07-15T12:00:00Z"), "Europe/Berlin")).toMatch(/^(CEST|GMT\+2)$/);
    // A half-typed date in the form still gets a zone: today's.
    expect(zoneName("", "UTC")).toBe("UTC");
  });
});

describe("nav", () => {
  it("has unique chord keys", () => {
    const keys = NAV.map((n) => n.key);
    expect(new Set(keys).size).toBe(keys.length);
  });
  it("resolves nested paths to their section", () => {
    expect(navFor("/")?.id).toBe("home");
    expect(navFor("/findings/123")?.id).toBe("findings");
    expect(navFor("/findings-elsewhere")).toBeUndefined();
    // Every page of the Admin area belongs to its one entry, and to its own item in the area's menu.
    expect(navFor("/admin/users")?.id).toBe("admin");
    expect(adminNavFor("/admin/users")?.id).toBe("users");
    expect(adminNavFor("/admin")?.id).toBe("admin-overview");
    expect(navFor("/nope")).toBeUndefined();
  });

  it("shows an entry to whoever holds its permission, or any of a list", () => {
    const can = (p: string) => p === "ai:approve";
    expect(canSee({ permission: undefined }, can)).toBe(true);
    expect(canSee({ permission: "scans:run" }, can)).toBe(false);
    expect(canSee({ permission: ["scans:run", "ai:approve"] }, can)).toBe(true);
  });
});

describe("windowPhase", () => {
  const now = Date.parse("2026-10-27T12:00:00Z");
  it("names an upcoming window by when it opens", () => {
    const w = windowPhase("2026-10-30T12:00:00Z", "2026-11-10T12:00:00Z", now);
    expect(w.phase).toBe("upcoming");
    expect(w.label).toMatch(/^opens in 3 days/);
  });
  it("flags an open window with under 72 hours left", () => {
    expect(windowPhase("2026-10-20T12:00:00Z", "2026-10-29T12:00:00Z", now)).toMatchObject({ phase: "open", soon: true });
    expect(windowPhase("2026-10-20T12:00:00Z", "2026-11-20T12:00:00Z", now)).toMatchObject({ phase: "open", soon: false });
  });
  it("says closed once the window has passed, not that it opens in the past", () => {
    const w = windowPhase("2026-10-01T12:00:00Z", "2026-10-25T12:00:00Z", now);
    expect(w.phase).toBe("closed");
    expect(w.label).toMatch(/^closed 2 days ago/);
  });
});

describe("csv", () => {
  it("quotes cells with commas, quotes and newlines", () => {
    expect(csvCell('a,"b"')).toBe('"a,""b"""');
    expect(csvCell("line\nbreak")).toBe('"line\nbreak"');
    expect(csvCell(null)).toBe("");
  });
  it("defuses spreadsheet formulas in text taken from a target", () => {
    expect(csvCell("=HYPERLINK(1)")).toBe("'=HYPERLINK(1)");
    expect(csvCell("@cmd")).toBe("'@cmd");
    // A real negative number is data, not a formula.
    expect(csvCell(-1.5)).toBe("-1.5");
  });
  it("joins a header and rows with CRLF", () => {
    expect(toCsv(["a", "b"], [[1, "x"]])).toBe("a,b\r\n1,x\r\n");
  });
});

describe("summarizeAuditDetails", () => {
  it("leaves out empty values", () => {
    expect(summarizeAuditDetails({ error: "", status: "completed", findings_new: 17 })).toBe(
      "status=completed  findings_new=17",
    );
    expect(summarizeAuditDetails({ note: "" })).toBe("");
  });
  it("spells out the counts a deletion records, leaving out the zeros", () => {
    expect(
      summarizeAuditDetails({
        name: "Q4",
        removed: { targets: 2, scans: 0, findings: 14, documents: 1 },
        organization: "Acme",
      }),
    ).toBe("name=Q4  removed=targets:2/findings:14/documents:1  organization=Acme");
    expect(summarizeAuditDetails({ removed: { scans: 0 } })).toBe("");
  });
});

describe("inAppPath", () => {
  it("accepts a page of this app, with its query and fragment", () => {
    for (const path of ["/", "/findings", "/findings?sev=high&q=a%2Fb", "/projects/p1/targets/t1#scans"]) {
      expect(inAppPath(path)).toBe(path);
    }
  });
  it("refuses anything that could leave the app", () => {
    for (const path of [
      "//evil.example",
      "///evil.example",
      "/\\evil.example",
      "\\\\evil.example",
      "https://evil.example",
      "javascript:alert(1)",
      "data:text/html,x",
      "evil.example/findings",
      "/\t/evil.example",
      "/\n/evil.example",
      "",
      null,
      undefined,
      42,
      { from: "/" },
    ]) {
      expect(inAppPath(path)).toBeNull();
    }
  });
  it("refuses the sign-in page, which would only send them round again", () => {
    expect(inAppPath("/login")).toBeNull();
    expect(inAppPath("/login?error=sso_failed")).toBeNull();
  });
});

describe("the page kept across single sign-on", () => {
  it("is given back once", () => {
    stashSsoReturn({ from: "/findings?sev=high" });
    expect(takeSsoReturn()).toBe("/findings?sev=high");
    expect(takeSsoReturn()).toBeNull();
  });
  it("is not replaced by a sign-in that came from nowhere in particular", () => {
    stashSsoReturn({ from: "/audit" });
    stashSsoReturn(null);
    expect(takeSsoReturn()).toBe("/audit");
  });
  it("is checked again when read: what is in storage is not trusted", () => {
    sessionStorage.setItem("rs-sso-return", "//evil.example");
    expect(takeSsoReturn()).toBeNull();
    expect(sessionStorage.getItem("rs-sso-return")).toBeNull();
    stashSsoReturn({ from: "https://evil.example" });
    expect(sessionStorage.getItem("rs-sso-return")).toBeNull();
  });
});

describe("returnPath", () => {
  it("returns to the page that asked for the sign-in", () => {
    expect(returnPath({ from: "/findings?sev=high" })).toBe("/findings?sev=high");
  });
  it("falls back to the overview for anything that isn't one of our pages", () => {
    expect(returnPath(null)).toBe("/");
    expect(returnPath({ from: "//evil.example" })).toBe("/");
    expect(returnPath({ from: "https://evil.example" })).toBe("/");
    expect(returnPath({ from: "/login" })).toBe("/");
  });
});

describe("oneOf", () => {
  it("keeps allowed values and replaces anything else", () => {
    expect(oneOf("high", ["all", "high"], "all")).toBe("high");
    expect(oneOf("bogus", ["all", "high"], "all")).toBe("all");
  });
});

describe("the network test classes", () => {
  it("have labels wherever a test class is shown", () => {
    expect(TEST_CLASS.host_discovery.label).toBe("Host discovery");
    expect(TEST_CLASS.network_services.label).toBe("Network services");
    expect(TARGET_TYPE.network_range).toBe("Network range");
  });

  it("are not baseline checks: they cannot be chosen as checks or switched off", () => {
    expect(BASELINE_TEST_CLASSES).not.toContain("host_discovery");
    expect(BASELINE_TEST_CLASSES).not.toContain("network_services");
    // The engines stay out as before, and the built-in checks stay in.
    expect(BASELINE_TEST_CLASSES).not.toContain("nuclei");
    expect(BASELINE_TEST_CLASSES).toContain("security_headers");
  });

  it("leave out the input tests: they run only as a person approved them, and are not retested alone", () => {
    expect(TEST_CLASS.input_validation.label).toBe("Input tests");
    expect(BASELINE_TEST_CLASSES).not.toContain("input_validation");
  });
});

describe("where a network finding is", () => {
  it("is a host, a port or a range, with a key that is not a query parameter", () => {
    expect(isNetworkFinding({ endpoint: "10.0.0.5:22/tcp", param: "tcp/22:telnet" })).toBe(true);
    expect(isNetworkFinding({ endpoint: "10.0.0.5", param: "tcp/open-ports" })).toBe(true);
    expect(isNetworkFinding({ endpoint: "10.0.0.0/24", param: "hosts" })).toBe(true);
  });

  it("is not a path, whatever its parameter is called", () => {
    expect(isNetworkFinding({ endpoint: "/search", param: "q" })).toBe(false);
    expect(isNetworkFinding({ endpoint: "/inventory", param: "hosts" })).toBe(false);
    expect(isNetworkFinding({ endpoint: "/", param: "" })).toBe(false);
  });

  it("leaves a range's address as it is written", () => {
    expect(displayAddress("10.0.0.0/24")).toBe("10.0.0.0/24");
  });
});

describe("pageNumbers", () => {
  it("offers every page when there are few, else the ends and the pages around the one on screen", () => {
    expect(pageNumbers(1, 1)).toEqual([1]);
    expect(pageNumbers(3, 7)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(pageNumbers(1, 12)).toEqual([1, 2, 3, 4, 5, "gap", 12]);
    expect(pageNumbers(6, 12)).toEqual([1, "gap", 5, 6, 7, "gap", 12]);
    expect(pageNumbers(12, 12)).toEqual([1, "gap", 8, 9, 10, 11, 12]);
  });
});
