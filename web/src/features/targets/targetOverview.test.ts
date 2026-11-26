import { describe, expect, it } from "vitest";

import type { Pentest } from "@/lib/types_ext";
import { finding, ref, scan } from "./overview.fixtures";
import type { TargetLastRun } from "@/lib/types_ext";
import {
  byUrgency,
  foundBy,
  foundByNote,
  latestCompleted,
  lastRunName,
  lastRunNote,
  latestScan,
  notRunYet,
  openByLatestRun,
  pentestFacts,
  runAction,
  runNote,
  runTitle,
  runWhat,
  severityCounts,
  shortDate,
  shortDateTime,
  sinceLatestScan,
  span,
  waitingOn,
} from "./targetOverview";

// Round 1 and 2 of a pentest on Nov 23, a full scan after it on Nov 24, and
// one waiting for approval.
const R1 = scan({ id: "r1", pentest_id: "pt", round: 1, started_at: "2026-11-23T16:30:00Z", finished_at: "2026-11-23T16:31:00Z", created_at: "2026-11-23T16:27:00Z", pentest_findings: 3 });
const R2 = scan({ id: "r2", pentest_id: "pt", round: 2, started_at: "2026-11-23T19:17:00Z", finished_at: "2026-11-23T19:21:00Z", created_at: "2026-11-23T19:14:00Z", pentest_findings: 3 });
const FULL = scan({ id: "full", findings_total: 14, findings_new: 2 });
const OLD = scan({ id: "old", profile: "quick", started_at: "2026-11-19T09:05:00Z", finished_at: "2026-11-19T09:16:00Z", created_at: "2026-11-19T09:02:00Z" });
const WAITING = scan({ id: "w", status: "awaiting_approval", started_at: null, finished_at: null, created_at: "2026-11-25T21:30:00Z" });
const SCANS = [WAITING, FULL, R2, R1, OLD];

const ROWS = [
  finding({ id: "new1", status: "open", found_by: ref(FULL), last_seen_by: ref(FULL), severity: "info" }),
  finding({ id: "new2", status: "open", found_by: ref(FULL), last_seen_by: ref(FULL), severity: "low" }),
  // Fixed by now: not counted as new however it was found.
  finding({ id: "gone-closed", status: "closed", found_by: ref(FULL), last_seen_by: ref(FULL) }),
  finding({ id: "reopened", status: "reopened", found_by: ref(R2), last_seen_by: ref(FULL), severity: "high", priority: "p1" }),
  finding({ id: "sqli", status: "confirmed", found_by: ref(R2), last_seen_by: ref(R2), latest_run: "not_checked", severity: "critical", priority: "p1" }),
  finding({ id: "idor", status: "fix_claimed", found_by: ref(R2), last_seen_by: ref(R2), latest_run: "not_checked", severity: "high", priority: "p1" }),
  finding({ id: "host", status: "open", found_by: ref(R2), last_seen_by: ref(R2), latest_run: "no_longer_observed", severity: "high", priority: "p1" }),
  finding({ id: "xss", status: "in_progress", found_by: ref(R1), last_seen_by: ref(FULL), severity: "high", priority: "p1", assignee_name: "Sam Developer" }),
  finding({ id: "cookie", status: "assigned", found_by: ref(OLD), last_seen_by: ref(FULL), priority: "p2", assignee_name: "Sam Developer" }),
  finding({ id: "manual", status: "confirmed", is_manual: true, severity: "low" }),
];

describe("what a target's overview reads off its rows", () => {
  it("takes the newest completed run, and the newest whole scan apart from a pentest's rounds", () => {
    expect(latestCompleted(SCANS)?.id).toBe("full");
    expect(latestCompleted([R1, R2, OLD])?.id).toBe("r2");
    expect(latestScan([R1, R2, OLD])?.id).toBe("old");
    expect(latestScan([WAITING])).toBeNull();
  });

  it("says what the latest scan changed, for the findings still open", () => {
    const since = sinceLatestScan(ROWS, SCANS)!;
    expect(since.scan.id).toBe("full");
    expect(since.fresh.map((f) => f.id)).toEqual(["new1", "new2"]);
    expect(since.reopened.map((f) => f.id)).toEqual(["reopened"]);
    expect(since.gone).toBe(1);
  });

  it("does not guess what a scan no longer saw when a later round is what the rows speak of", () => {
    const later = scan({ id: "r3", pentest_id: "pt", round: 3, finished_at: "2026-11-25T10:00:00Z", created_at: "2026-11-25T09:00:00Z" });
    expect(sinceLatestScan(ROWS, [later, ...SCANS])!.gone).toBeNull();
    // …unless the scan kept its own summary.
    const kept = { ...FULL, summary: { previous_scan_id: null, previous_finished_at: null, counts: { new: 2, reopened: 1, no_longer_observed: 3, unchanged: 0, not_checked: 0 }, new: [], reopened: [], no_longer_observed: [] } };
    expect(sinceLatestScan(ROWS, [later, kept, R2, R1])!.gone).toBe(3);
  });

  it("counts what waits on someone, and who has the assigned ones", () => {
    const wait = waitingOn(ROWS);
    expect(wait.triage.map((f) => f.id)).toEqual(["new1", "new2", "reopened", "host"]);
    expect(wait.retest.map((f) => f.id)).toEqual(["idor"]);
    expect(wait.assigned.map((f) => f.id)).toEqual(["xss", "cookie"]);
    expect(wait.assignees).toEqual(["Sam Developer"]);
  });

  it("adds the open findings up by how the latest run saw them, the ones added by hand apart", () => {
    expect(openByLatestRun(ROWS)).toEqual({ manual: 1, reported: 5, notChecked: 2, gone: 1 });
    expect(severityCounts(ROWS.filter((f) => f.status !== "closed"))).toEqual({
      critical: 1,
      high: 4,
      medium: 1,
      low: 2,
      info: 1,
    });
  });

  it("puts the most urgent first: priority, then severity, then score", () => {
    const sorted = [...ROWS].sort(byUrgency).map((f) => f.id);
    expect(sorted.slice(0, 2)).toEqual(["sqli", "reopened"]);
    expect(sorted.indexOf("cookie")).toBeLessThan(sorted.indexOf("manual"));
  });

  it("names the run that found a finding, and what has happened since", () => {
    const by = (id: string) => ROWS.find((f) => f.id === id)!;
    expect(foundBy(by("sqli"))).toBe("Pentest round 2");
    // Dates in the glossary's order: "19 Nov".
    expect(foundBy(by("cookie"))).toBe("Quick scan · 19 Nov");
    expect(foundBy(by("manual"))).toBe("Manual");
    expect(foundByNote(by("sqli"), FULL)).toBe("Not re-tested since");
    expect(foundByNote(by("host"), FULL)).toBe("No longer seen 24 Nov");
    expect(foundByNote(by("xss"), FULL)).toBe("Seen again 24 Nov");
    expect(foundByNote(by("new1"), FULL)).toBeNull();
    expect(foundByNote(by("manual"), FULL)).toBeNull();
  });

  it("sums a pentest up: its rounds, what they found, what the scan after it did not re-test", () => {
    const pentest = {
      id: "pt",
      target_id: "t1",
      status: "open",
      note: "",
      started_by_name: "Dana Lead",
      closed_by_name: "",
      created_at: null,
      closed_at: null,
      rounds: [
        { scan_id: "r2", round: 2, status: "completed", started_at: R2.started_at, finished_at: R2.finished_at, created_at: R2.created_at },
        { scan_id: "r1", round: 1, status: "completed", started_at: R1.started_at, finished_at: R1.finished_at, created_at: R1.created_at },
      ],
      families: [
        { key: "enumeration", title: "Directories and sensitive files", suggested: true },
        { key: "recon", title: "Reconnaissance", suggested: false },
      ],
      next_round: 3,
      blocked: "",
      proposal: null,
    } as unknown as Pentest;
    const facts = pentestFacts(pentest, ROWS, SCANS);
    expect(facts.from).toBe(R1.started_at);
    expect(facts.to).toBe(R2.finished_at);
    // As the server counted them between its rounds.
    expect(facts.found).toBe(3);
    // sqli and idor; the reopened one was seen again by the scan.
    expect(facts.notRetested).toBe(2);
    expect(facts.laterScan?.id).toBe("full");
    expect(facts.next).toBe(3);
    expect(facts.suggested).toEqual(["Directories and sensitive files"]);

    // A round waiting for approval: no other can be planned.
    const waiting = { ...pentest, rounds: [...pentest.rounds, { scan_id: "r3", round: 3, status: "awaiting_approval" }] } as Pentest;
    expect(pentestFacts(waiting, ROWS, SCANS).next).toBeNull();
    expect(pentestFacts(waiting, ROWS, SCANS).waiting?.round).toBe(3);
    // Nothing after its last round: what was not re-tested cannot be told.
    expect(pentestFacts(pentest, ROWS, [R2, R1]).notRetested).toBeNull();
  });

  it("puts each run in a line: what it was, how it went, and what can be done with it", () => {
    expect(runWhat(FULL)).toBe("Full · Active · 14 findings");
    expect(runWhat(R2)).toBe("Pentest round 2 · Full · Active · 0 findings");
    expect(runNote(FULL)).toBe("2 new");
    expect(runNote(WAITING)).toBe("Nothing sent yet");
    const failed = scan({ status: "failed", error: "Signing in again failed 3 times (login answered 429)" });
    expect(runNote(failed)).toBe("Signing in again failed 3 times (login answered 429)");
    expect(runNote(scan({ status: "cancelled", started_at: "2026-11-24T11:24:00Z", finished_at: "2026-11-24T11:24:30Z" }))).toBe(
      "Stopped after 30 s",
    );
    expect(runAction(WAITING)).toBe("Review plan");
    // Someone who may not approve it opens it.
    expect(runAction(WAITING, false)).toBe("Open");
    expect(runAction(failed)).toBe("Why it failed");
    expect(runAction(FULL)).toBe("Open");
  });

  it("names the families a next round would hold", () => {
    expect(notRunYet([])).toBe("");
    expect(notRunYet(["Directories and sensitive files"])).toBe("Not run yet: Directories and sensitive files");
    expect(notRunYet(["A", "B", "C", "D"])).toBe("Not run yet: A, B and 2 more");
  });

  it("names a run by its kind, a pentest's round as a run like any other", () => {
    expect(runTitle(FULL)).toBe("Full scan");
    expect(runTitle(OLD)).toBe("Quick scan");
    expect(runTitle(R2)).toBe("Pentest round 2");
  });

  it("puts a target's newest run in two lines, whatever ran", () => {
    const last = (over: Partial<TargetLastRun>): TargetLastRun => ({
      kind: "scan",
      id: "x",
      status: "completed",
      profile: "full",
      round: null,
      version: "",
      created_at: "2026-11-26T04:00:00Z",
      finished_at: "2026-11-26T04:05:00Z",
      findings_total: 25,
      findings_new: 0,
      findings_reopened: 0,
      ...over,
    });
    expect(lastRunName(last({}))).toBe("Full scan");
    expect(lastRunNote(last({}))).toBe("26 Nov · 25 findings");
    expect(lastRunName(last({ kind: "round", round: 2 }))).toBe("Pentest round 2");
    expect(lastRunName(last({ kind: "build", profile: null, version: "3.4.1 (341)" }))).toBe("Build 3.4.1 (341) analysed");
    expect(lastRunNote(last({ status: "awaiting_approval", finished_at: null }))).toBe("26 Nov · plan waiting for approval");
    expect(lastRunNote(last({ status: "failed" }))).toBe("26 Nov · failed");
  });

  it("writes dates in the glossary's order, with the year only when it is not this one", () => {
    const year = new Date().getFullYear();
    expect(shortDate(`${year}-11-17T04:04:00Z`)).toBe("17 Nov");
    expect(shortDateTime(`${year}-11-17T04:04:00Z`)).toBe("17 Nov, 04:04");
    expect(shortDateTime(`${year + 1}-11-17T04:04:00Z`)).toBe(`17 Nov ${year + 1}, 04:04`);
    expect(span(`${year}-11-23T16:30:00Z`, `${year}-11-23T19:21:00Z`)).toBe("23 Nov, 16:30 to 19:21");
  });
});
