import { describe, expect, it } from "vitest";

import type { Finding, FindingRow } from "@/lib/types";
import { proposalLine } from "./ai";
import { bulkBody, bulkMessage, canMove, triageable } from "./bulk";
import { monthsAhead } from "./dates";
import { describe as sentence } from "./history";
import {
  actionLabel,
  checkRerun,
  findingMarkers,
  sightings,
  foundByLabel,
  isAutoRetestable,
  isRequestParam,
  mayMove,
  nextStep,
  retestKind,
  runLabel,
  scoreRating,
  showsTriage,
  statusName,
} from "./lifecycle";
import { queueAddress, readQueue, ruleFindingsPath, walkPath } from "./queue";
import { referenceLabels } from "./remediation";

const f = (over: Partial<Finding>) =>
  ({ status: "open", allowed_transitions: [], is_manual: false, test_class: "security_headers", param: "", ...over }) as Finding;
const row = (over: Partial<FindingRow>) => ({ id: "f", status: "open", assignee_id: null, ...over }) as FindingRow;

describe("a finding's next step", () => {
  const triager = { canTriage: true, canRun: false };

  it("leaves the triage decisions to the Triage area, and the fix to the person fixing it", () => {
    // Confirm, Assign and Mark false positive are the Triage area's.
    expect(nextStep(f({ status: "open", allowed_transitions: ["confirmed"] }), triager)).toBeNull();
    expect(nextStep(f({ status: "confirmed", allowed_transitions: ["assigned"] }), triager)).toBeNull();
    expect(showsTriage({ canTriage: true, finding: f({ status: "reopened" }) })).toBe(true);
    expect(showsTriage({ canTriage: true, finding: f({ status: "assigned" }) })).toBe(false);
    expect(showsTriage({ canTriage: false, finding: f({ status: "open" }) })).toBe(false);
    // Starting and claiming the fix are the next step of whoever it is assigned to.
    const fixer = { canTriage: false, canRun: false, fixer: true };
    expect(nextStep(f({ status: "assigned", allowed_transitions: ["in_progress"] }), fixer)).toEqual({ kind: "status", to: "in_progress" });
    expect(nextStep(f({ status: "reopened", allowed_transitions: ["in_progress"] }), fixer)).toEqual({ kind: "status", to: "in_progress" });
    expect(nextStep(f({ status: "in_progress", allowed_transitions: ["fix_claimed"] }), fixer)).toEqual({ kind: "status", to: "fix_claimed" });
    // Not to a triager it is not assigned to.
    expect(nextStep(f({ status: "assigned", allowed_transitions: ["in_progress"] }), triager)).toBeNull();
  });

  it("lets the person fixing a finding make the fixing moves only", () => {
    const fixer = { canTriage: false, fixer: true };
    const assigned = f({ status: "assigned", allowed_transitions: ["in_progress", "confirmed", "false_positive"] });
    expect(mayMove(assigned, "in_progress", fixer)).toBe(true);
    expect(mayMove(assigned, "false_positive", fixer)).toBe(false);
    expect(mayMove(assigned, "false_positive", { canTriage: true })).toBe(true);
    expect(mayMove(f({ status: "fix_claimed", allowed_transitions: ["retest", "in_progress"] }), "in_progress", fixer)).toBe(true);
    expect(mayMove(assigned, "in_progress", { canTriage: false, fixer: false })).toBe(false);
  });

  it("retests a claimed fix where the check can be re-run, by hand where it cannot", () => {
    const claimed = { status: "fix_claimed" as const, allowed_transitions: ["retest" as const, "in_progress" as const] };
    expect(nextStep(f(claimed), { canTriage: false, canRun: true })).toEqual({ kind: "retest" });
    // A triager who cannot run scans waits for someone who can.
    expect(nextStep(f(claimed), triager)).toBeNull();
    // By hand: the retest is recorded, and its outcome moves the finding.
    expect(nextStep(f({ ...claimed, is_manual: true }), triager)).toEqual({ kind: "record" });
    // The server refused the automated retest: by hand, then.
    expect(nextStep(f(claimed), { ...triager, autoRefused: true })).toEqual({ kind: "record" });
  });

  it("plans the retest of a claimed fix found by changing the target, and waits for its plan", () => {
    const claimed = {
      status: "fix_claimed" as const,
      allowed_transitions: ["retest" as const, "in_progress" as const],
      retest_kind: "plan" as const,
    };
    const tester = { canTriage: true, canRun: true };
    expect(nextStep(f(claimed), tester)).toEqual({ kind: "plan" });
    // Its plan waits for approval or runs: its end moves the finding.
    expect(nextStep(f(claimed), { ...tester, pendingPlan: true })).toBeNull();
    // Someone who cannot run scans retests it by hand.
    expect(nextStep(f(claimed), triager)).toEqual({ kind: "record" });
  });

  it("goes by who the finding says retests it, before what its check suggests", () => {
    const zap = { is_manual: false, test_class: "zap", param: "zap-10038" };
    expect(retestKind(f(zap))).toBe("person");
    expect(retestKind(f({ ...zap, retest_kind: "engine" }))).toBe("engine");
    expect(isAutoRetestable(f({ ...zap, retest_kind: "engine" }))).toBe(true);
    // An account check's finding: the engine's where the server says so.
    const access = { is_manual: false, test_class: "access_matrix", param: "" };
    expect(retestKind(f(access))).toBe("person");
    expect(retestKind(f({ ...access, retest_kind: "engine" }))).toBe("engine");
  });

  it("waits for a running retest, and asks a manual one for its record", () => {
    const retest = { status: "retest" as const, allowed_transitions: ["closed" as const, "reopened" as const] };
    expect(nextStep(f(retest), triager)).toBeNull();
    expect(nextStep(f({ ...retest, is_manual: true }), triager)).toEqual({ kind: "record" });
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
      title: "Closed 3 findings as fixed",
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

describe("the words a reader sees", () => {
  it("names the statuses as the glossary does, and as a client reads them", () => {
    expect(statusName("retest")).toBe("Fix to verify");
    expect(statusName("fix_claimed")).toBe("Fix claimed");
    expect(statusName("open")).toBe("Open");
    expect(statusName("open", { client: true })).toBe("Awaiting review");
    expect(statusName("confirmed", { client: true })).toBe("Confirmed");
  });

  it("does not tell a client twice that nobody confirmed a finding", () => {
    const lead = { lead: true, engine: "baseline" as const, latest_run: "reported" as const };
    expect(findingMarkers(lead).map((m) => m.label)).toEqual(["Unconfirmed"]);
    expect(findingMarkers(lead, { client: true })).toEqual([]);
    // A CVE attackers are known to use: said to everyone, the client included.
    const used = { ...lead, lead: false, known_exploited: true };
    expect(findingMarkers(used).map((m) => m.label)).toEqual(["Known exploited"]);
    expect(findingMarkers(used, { client: true }).map((m) => m.key)).toEqual(["exploited"]);
    // Where the finding keeps the catalogue entry, the tip says when and which.
    expect(findingMarkers(used)[0]!.reason).toMatch(/one step higher for that\.$/);
    const entry = { ...used, kev_added_on: "2021-12-10", kev_catalog_version: "2026.11.27" };
    expect(findingMarkers(entry)[0]!.reason).toMatch(
      /one step higher for that\. CISA added it on 10 Dec 2021 \(catalogue version 2026\.11\.27\)\.$/,
    );
    expect(findingMarkers({ ...entry, kev_catalog_version: "" })[0]!.reason).toMatch(/CISA added it on 10 Dec 2021\.$/);
  });

  it("marks a finding nobody vouched for, and one with nothing behind it", () => {
    const row = { lead: false, engine: "zap" as const, latest_run: "reported" as const };
    // Open: its status already says that nobody has decided.
    expect(findingMarkers({ ...row, status: "open", awaiting: "sign_off" })).toEqual([]);
    // Past open without a sign-off: the exception, marked.
    const accepted = findingMarkers({ ...row, status: "risk_accepted", awaiting: "sign_off" });
    expect(accepted.map((m) => m.label)).toEqual(["Not signed off"]);
    expect(accepted[0]!.reason).toMatch(/not released until a person signs it off/);
    const bare = findingMarkers({ ...row, status: "confirmed", awaiting: "evidence" });
    expect(bare.map((m) => m.label)).toEqual(["No evidence"]);
    // The client's side is told neither: a draft is not theirs to see.
    expect(findingMarkers({ ...row, status: "confirmed", awaiting: "evidence" }, { client: true })).toEqual([]);
    // A lead that did not come from a scan says so.
    const imported = findingMarkers({ ...row, lead: true, is_manual: true, status: "open", awaiting: "sign_off" });
    expect(imported.map((m) => m.key)).toEqual(["lead"]);
    expect(imported[0]!.reason).toMatch(/did not come from a scan of this product/);
  });

  it("marks a finding a newer CVE feed filed, and never counts it as seen", () => {
    const filed = {
      lead: true,
      engine: "apk" as const,
      latest_run: "reported" as const,
      known_exploited: true,
      feed_matched_at: "2026-12-09T03:00:00Z",
    };
    expect(findingMarkers(filed).map((m) => m.key)).toEqual(["lead", "feed", "exploited"]);
    expect(findingMarkers(filed)[1]!.reason).toMatch(/library of the latest build on record/);
    // A client is told too: it is how the finding came about, not a matter of review.
    expect(findingMarkers(filed, { client: true }).map((m) => m.key)).toEqual(["feed", "exploited"]);
    expect(findingMarkers({ ...filed, feed_matched_at: null }).map((m) => m.key)).toEqual(["lead", "exploited"]);

    const when = (iso: string) => `on ${iso.slice(0, 10)}`;
    const seen = { times_seen: 0, last_seen_at: "2026-12-09T03:00:00Z", feed_matched_at: "2026-12-09T03:00:00Z" };
    expect(sightings(seen, when)).toBe("Not observed · matched by the CVE feed on 2026-12-09");
    expect(sightings({ ...seen, times_seen: 1, feed_matched_at: null }, when)).toBe("1 time · last on 2026-12-09");
    expect(sightings({ ...seen, times_seen: 3, feed_matched_at: undefined }, when)).toBe("3 times · last on 2026-12-09");
  });

  it("names a reference by the CVE or CWE it is about", () => {
    expect(
      referenceLabels([
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
        "https://cwe.mitre.org/data/definitions/22.html",
        "https://httpd.apache.org/security/vulnerabilities_24.html",
        "https://owasp.org/Top10/A06_2021/",
        "https://owasp.org/www-project-cheat-sheets/",
      ]),
    ).toEqual([
      "CVE-2021-41773",
      "CVE-2021-42013",
      "CWE-22",
      "httpd.apache.org",
      "owasp.org · A06_2021",
      "owasp.org · www-project-cheat-sheets",
    ]);
  });

  it("says each change in a finding's history as a sentence, naming people", () => {
    expect(
      sentence({ action: "finding.update", details: { from: "confirmed", to: "assigned", changed: ["assignee_id", "status"], assignee: "Tom" } }),
    ).toEqual({ title: "Moved from Confirmed to Assigned", detail: "Assigned to Tom" });
    expect(sentence({ action: "finding.update", details: { from: "open", to: "open", changed: ["assignee_id"], assignee: "" } })).toEqual({
      title: "Unassigned",
      detail: undefined,
    });
    expect(sentence({ action: "finding.update", details: { from: "fix_claimed", to: "retest", changed: ["status"] } }).title).toBe(
      "Moved from Fix claimed to Fix to verify",
    );
    expect(sentence({ action: "finding.suppressed_by_rule", details: { rule_title: "Missing header" } })).toEqual({
      title: "Marked false positive by a rule",
      detail: "Missing header",
    });
  });

  it("says what a triage proposal changes, and only what it changes", () => {
    const p = { agent: "triage" as const, title: "", summary: "", proposed: { priority: "p1", cvss4_score: 9.3 } };
    expect(proposalLine(p, { priority: "p3", cvss4_score: 5.3 })).toBe("Priority P3 → P1 · CVSS 4.0 5.3 → 9.3 Critical");
    expect(proposalLine(p, { priority: "p1", cvss4_score: 9.3 })).toBe("Priority P1 · CVSS 4.0 9.3 Critical");
    expect(proposalLine({ ...p, proposed: { false_positive: true } }, { priority: null, cvss4_score: 0 })).toBe(
      "Mark it a false positive",
    );
    expect(
      proposalLine({ agent: "remediation", title: "Remediation for CWE-89", summary: "", proposed: { summary: "Bind parameters" } }, {
        priority: null,
        cvss4_score: 0,
      }),
    ).toBe("Bind parameters");
  });
});

describe("the list a finding is opened from", () => {
  it("is carried as the Findings page's own address, and read back", () => {
    const { filters, sort } = readQueue(new URLSearchParams("view=triage&sev=high&q=sql&sort=cvss&dir=desc"));
    expect(filters).toEqual({ view: "triage", q: "sql", sev: "high", narrow: "", priority: "all", rule: "" });
    expect(sort).toEqual({ key: "cvss", dir: "desc" });
    const address = queueAddress(filters, sort);
    expect(address).toBe("view=triage&q=sql&sev=high&sort=cvss&dir=desc");
    expect(readQueue(new URLSearchParams(address)).filters).toEqual(filters);
    expect(walkPath("f9", "view=triage", 4)).toBe("/findings/f9?from=view%3Dtriage&at=4");
  });

  it("falls back for what it does not know, and for a view the reader does not have", () => {
    expect(readQueue(new URLSearchParams("view=bogus&sev=nope&rule=not-an-id")).filters).toEqual({
      view: "open",
      q: "",
      sev: "all",
      narrow: "",
      priority: "all",
      rule: "",
    });
    // A developer's list starts on their own findings.
    expect(readQueue(new URLSearchParams(""), "mine").filters.view).toBe("mine");
    // A client viewer has no To triage.
    expect(readQueue(new URLSearchParams("view=triage"), "open", ["open", "being_fixed", "fixed", "accepted_risk"]).filters.view).toBe(
      "open",
    );
    expect(ruleFindingsPath("r1")).toBe("/findings?view=closed&rule=r1");
  });
});

describe("helpers", () => {
  it("asks the triage agent only about what it can still rate", () => {
    expect(triageable({ status: "open", severity_confirmed: false })).toBe(true);
    expect(triageable({ status: "open", severity_confirmed: true })).toBe(false);
    expect(triageable({ status: "closed", severity_confirmed: false })).toBe(false);
  });

  it("sends a bulk step's reason as the findings' note", () => {
    expect(bulkBody(row({ status: "open" }), { kind: "status", to: "false_positive", note: " Escaped server-side " })).toEqual({
      status: "false_positive",
      triage_note: "Escaped server-side",
    });
  });

  it("counts months ahead as a calendar day", () => {
    expect(monthsAhead(3, new Date(2026, 10, 26))).toBe("2027-02-26");
    expect(monthsAhead(0, new Date(2026, 0, 5))).toBe("2026-01-05");
  });
});
