import { describe, expect, it } from "vitest";

import { fullDate, hostAndPort, requestNote, shortDay, targetTitle, whoCanAllow } from "./scanWords";

describe("how the Scans area names things", () => {
  it("names a target by its name and port, the address alone where it has no name", () => {
    expect(targetTitle({ label: "Patient portal", hostname: "127.0.0.1", base_url: "http://127.0.0.1:8101" })).toBe(
      "Patient portal · 127.0.0.1:8101",
    );
    expect(targetTitle({ label: "", hostname: "shop.example", base_url: "https://shop.example" })).toBe("shop.example");
    // A range has no scheme: it reads as it is.
    expect(hostAndPort("10.40.12.0/24")).toBe("10.40.12.0/24");
    expect(hostAndPort("https://shop.example:443/")).toBe("shop.example");
  });

  it("writes one date format: day, month, year and a 24-hour time", () => {
    expect(fullDate("2026-11-17T04:04:00")).toBe("17 Nov 2026, 04:04");
    expect(fullDate(null)).toBe("—");
    expect(shortDay("2026-11-19T12:00:00")).toBe("19 Nov");
  });

  it("reads the note a plan carries for its approver", () => {
    expect(requestNote({ request_note: "Before the release" })).toBe("Before the release");
    expect(requestNote({})).toBe("");
    expect(requestNote(null)).toBe("");
  });

  it("names who may allow what a project does not: the Lead in charge first, then its Leads, then its Admins", () => {
    const team = [
      { id: "1", name: "Priya Raman", role: "Tester" },
      { id: "2", name: "Ana Ruiz", role: "Lead" },
      { id: "3", name: "Daniel Reyes", role: "Lead" },
      { id: "4", name: "Maya Okafor", role: "Admin" },
    ];
    expect(whoCanAllow(team, "Daniel Reyes")).toBe("Daniel Reyes (Lead)");
    // A tester in charge cannot allow it: the Leads are named instead.
    expect(whoCanAllow(team, "Priya Raman")).toBe("Ana Ruiz (Lead) or Daniel Reyes (Lead)");
    expect(whoCanAllow(team.filter((p) => p.role !== "Lead"))).toBe("Maya Okafor (Admin)");
    expect(whoCanAllow(undefined)).toBe("a Lead or Admin");
  });
});
