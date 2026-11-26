import { describe, expect, it } from "vitest";

import type { Finding, FindingRow } from "@/lib/types";
import { bulkBody, bulkMessage, canMove } from "./bulk";
import { actionLabel, checkRerun, foundByLabel, isRequestParam, nextStep, runLabel, scoreRating } from "./lifecycle";

const f = (over: Partial<Finding>) =>
  ({ status: "open", allowed_transitions: [], is_manual: false, test_class: "security_headers", param: "", ...over }) as Finding;
const row = (over: Partial<FindingRow>) => ({ id: "f", status: "open", assignee_id: null, ...over }) as FindingRow;

describe("a finding's next step", () => {
  const triager = { canTriage: true, canRun: false };

  it("follows the path, one step at a time", () => {
    expect(nextStep(f({ status: "open", allowed_transitions: ["confirmed"] }), triager)).toEqual({ kind: "status", to: "confirmed" });
    expect(nextStep(f({ status: "confirmed", allowed_transitions: ["assigned"] }), triager)).toEqual({ kind: "assign" });
    expect(nextStep(f({ status: "reopened", allowed_transitions: ["assigned"] }), triager)).toEqual({ kind: "assign" });
    expect(nextStep(f({ status: "assigned", allowed_transitions: ["in_progress"] }), triager)).toEqual({ kind: "status", to: "in_progress" });
    expect(nextStep(f({ status: "in_progress", allowed_transitions: ["fix_claimed"] }), triager)).toEqual({ kind: "status", to: "fix_claimed" });
  });

  it("retests a claimed fix where the check can be re-run, by hand where it cannot", () => {
    const claimed = { status: "fix_claimed" as const, allowed_transitions: ["retest" as const, "in_progress" as const] };
    expect(nextStep(f(claimed), { canTriage: false, canRun: true })).toEqual({ kind: "retest" });
    // A triager who cannot run scans waits for someone who can.
    expect(nextStep(f(claimed), triager)).toBeNull();
    expect(nextStep(f({ ...claimed, is_manual: true }), triager)).toEqual({ kind: "status", to: "retest" });
    // The server refused the automated retest: by hand, then.
    expect(nextStep(f(claimed), { ...triager, autoRefused: true })).toEqual({ kind: "status", to: "retest" });
  });

  it("waits for a running retest, and closes a manual one", () => {
    const retest = { status: "retest" as const, allowed_transitions: ["closed" as const, "reopened" as const] };
    expect(nextStep(f(retest), triager)).toBeNull();
    expect(nextStep(f({ ...retest, is_manual: true }), triager)).toEqual({ kind: "status", to: "closed" });
  });

  it("offers nothing a person may not do, or where the path has ended", () => {
    expect(nextStep(f({ status: "open", allowed_transitions: ["confirmed"] }), { canTriage: false, canRun: true })).toBeNull();
    expect(nextStep(f({ status: "closed", allowed_transitions: ["reopened"] }), triager)).toBeNull();
    expect(nextStep(f({ status: "false_positive", allowed_transitions: ["open"] }), triager)).toBeNull();
  });

  it("re-runs a check on an open finding only to look again", () => {
    expect(checkRerun(f({ status: "open" }), true)).toBe("verify");
    expect(checkRerun(f({ status: "confirmed" }), true)).toBe("retest");
    expect(checkRerun(f({ status: "closed" }), true)).toBeNull();
    expect(checkRerun(f({ status: "confirmed" }), false)).toBeNull();
    expect(checkRerun(f({ status: "confirmed", is_manual: true }), true)).toBeNull();
    expect(checkRerun(f({ status: "confirmed", test_class: "nuclei", param: "exposed-file" }), true)).toBe("retest");
  });
});

describe("names", () => {
  it("names a step forward and a step back differently", () => {
    expect(actionLabel("open", "confirmed")).toBe("Confirm");
    expect(actionLabel("assigned", "confirmed")).toBe("Back to confirmed");
    expect(actionLabel("reopened", "in_progress")).toBe("Start fixing");
    expect(actionLabel("retest", "in_progress")).toBe("Back to in progress");
    expect(actionLabel("risk_accepted", "open")).toBe("Back to open");
    expect(actionLabel("retest", "closed")).toBe("Close as fixed");
  });

  it("names the run that found a finding", () => {
    const run = { scan_id: "s", profile: "full" as const, intensity: "active" as const, pentest_id: null, round: null, finished_at: null };
    expect(runLabel(run)).toBe("Full scan");
    expect(runLabel({ ...run, profile: "quick" })).toBe("Quick scan");
    expect(runLabel({ ...run, profile: "focus" })).toBe("Focus scan");
    expect(runLabel({ ...run, pentest_id: "p", round: 2 })).toBe("Pentest round 2");
    expect(foundByLabel({ is_manual: true, engine: "baseline", found_by: null })).toBe("Manual");
    expect(foundByLabel({ is_manual: false, engine: "apk", found_by: null })).toBe("App analysis");
    expect(foundByLabel({ is_manual: false, engine: "baseline", found_by: null })).toBeNull();
  });

  it("calls a parameter a parameter only where it is one", () => {
    const base = { cve: "", engine: "baseline" as const, endpoint: "/", test_class: "security_headers" };
    expect(isRequestParam(f({ ...base, endpoint: "/search?q=", param: "q" }))).toBe(true);
    expect(isRequestParam(f({ ...base, test_class: "injection_probes", endpoint: "/reviews/new", param: "body" }))).toBe(true);
    expect(isRequestParam(f({ ...base, param: "x-frame-options" }))).toBe(false);
    expect(isRequestParam(f({ ...base, engine: "zap", param: "zap-10020" }))).toBe(false);
    expect(isRequestParam(f({ ...base, endpoint: "10.0.0.5:23/tcp", param: "tcp/23:telnet" }))).toBe(false);
  });

  it("rates a score in the CVSS bands", () => {
    expect([9.8, 7.1, 5.3, 2.1, 0].map(scoreRating)).toEqual(["Critical", "High", "Medium", "Low", "None"]);
  });
});

describe("bulk changes", () => {
  it("sends only the steps a finding's status allows", () => {
    expect(bulkBody(row({ status: "open" }), { kind: "status", to: "confirmed" })).toEqual({ status: "confirmed" });
    expect(bulkBody(row({ status: "confirmed" }), { kind: "status", to: "confirmed" })).toBeNull();
    expect(bulkBody(row({ status: "closed" }), { kind: "status", to: "confirmed" })).toBeNull();
    // Assigned needs someone assigned.
    expect(canMove(row({ status: "confirmed" }), "assigned")).toBe(false);
    expect(canMove(row({ status: "confirmed", assignee_id: "u" }), "assigned")).toBe(true);
  });

  it("assigns, moving a confirmed or reopened finding to Assigned as well", () => {
    const sam = { id: "u-sam", name: "Sam", email: "", role: "Developer" as const };
    expect(bulkBody(row({ status: "open" }), { kind: "assign", who: sam })).toEqual({ assignee_id: "u-sam" });
    expect(bulkBody(row({ status: "reopened" }), { kind: "assign", who: sam })).toEqual({ assignee_id: "u-sam", status: "assigned" });
    expect(bulkBody(row({ status: "confirmed" }), { kind: "assign", who: null })).toEqual({ assignee_id: null });
    expect(bulkBody(row({}), { kind: "priority", priority: "p2" })).toEqual({ priority: "p2" });
  });

  it("says in one message what changed, what was skipped and what failed", () => {
    expect(bulkMessage({ kind: "status", to: "closed" }, { changed: 3, skipped: 1, failed: 0 })).toEqual({
      title: "Moved 3 findings to Closed",
      description: "1 skipped: not possible from their status.",
      tone: "success",
    });
    expect(bulkMessage({ kind: "priority", priority: "p1" }, { changed: 1, skipped: 0, failed: 1, error: "Forbidden" })).toEqual({
      title: "Set 1 finding to P1",
      description: "1 failed: Forbidden",
      tone: "error",
    });
    expect(bulkMessage({ kind: "assign", who: null }, { changed: 2, skipped: 0, failed: 0 }).title).toBe("Unassigned 2 findings");
  });
});
