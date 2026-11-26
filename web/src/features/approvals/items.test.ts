import { describe, expect, it } from "vitest";

import { AWAITING, PERMISSIONS, letter, proposal, schedule } from "@/features/home/fixtures";
import {
  approvalItems,
  cardFacts,
  countByKind,
  proposalFacts,
  proposalKinds,
  proposalText,
  SECOND_PERSON,
  sameRating,
  scheduleSends,
  whereItGoes,
} from "./items";

const can = (role: keyof typeof PERMISSIONS) => (p: string) => PERMISSIONS[role].includes(p);

describe("cardFacts: the plan's own facts, as its card says them", () => {
  it("says a plan that changes nothing sends only reads, and holds it to its budget and engine times", () => {
    expect(
      cardFacts(
        {
          test_classes: ["security_headers", "nuclei", "zap"],
          estimated_requests: 78238,
          max_requests: 5000,
          nuclei_rate_limit: 20,
          nuclei_timeout_seconds: 3600,
          zap_timeout_seconds: 900,
        },
        false,
      ),
    ).toEqual([
      { label: "Sends", value: "GET, HEAD and OPTIONS only", tone: undefined },
      { label: "Changes to the target", value: "None", tone: "safe" },
      { label: "Limits", value: "5,000 requests + Nuclei 60 min + ZAP 15 min" },
    ]);
  });

  it("says a port scan alone sends TCP connections only, counted in connection attempts", () => {
    const ports = Array.from({ length: 1068 }, (_, i) => i + 1);
    expect(
      cardFacts({ test_classes: ["network_services"], ports, estimated_requests: 1068, max_requests: 5000 }, false),
    ).toEqual([
      { label: "Sends", value: "TCP connections only · a port scan of 1,068 ports", tone: undefined },
      { label: "Changes to the target", value: "None", tone: "safe" },
      { label: "Limits", value: "Up to 1,068 connection attempts" },
    ]);
  });

  it("names what a state-changing plan does to the target, in red", () => {
    const [sends, changes, limits] = cardFacts(
      {
        test_classes: ["security_headers"],
        destructive_classes: ["brute_force", "file_upload_abuse", "active_sql_injection"],
        estimated_requests: 12000,
      },
      true,
    );
    expect(sends).toEqual({ label: "Sends", value: "GET, POST and other methods", tone: "danger" });
    expect(changes).toEqual({
      label: "Changes to the target",
      value: "Default passwords; File upload and 1 more",
      tone: "danger",
    });
    expect(limits).toEqual({ label: "Limits", value: "Up to 12,000 requests" });
  });

  it("gives a range's discovery and ports as connection attempts", () => {
    expect(
      cardFacts({ test_classes: ["host_discovery", "network_services"], ports: [22, 80], estimated_requests: 2560 }, false),
    ).toEqual([
      { label: "Sends", value: "TCP connections only · host discovery, then 2 ports on each host found", tone: undefined },
      { label: "Changes to the target", value: "None", tone: "safe" },
      { label: "Limits", value: "Up to 2,560 connection attempts" },
    ]);
  });

  it("says what a schedule's runs send", () => {
    expect(scheduleSends(schedule({}))).toBe("GET, HEAD and OPTIONS only");
    expect(scheduleSends(schedule({ options: { port_scan: true } }))).toBe("GET, HEAD and OPTIONS, and TCP connections");
    expect(scheduleSends(schedule({}), "network_range")).toBe("TCP connections only");
  });
});

describe("approvalItems", () => {
  const rating = proposal({ id: "p1" });
  const round = proposal({ id: "p2", agent: "round_designer" });
  const sources = { scans: [AWAITING], proposals: [rating, round], letters: [letter({})], schedules: [schedule({})] };

  it("gives each role the decisions it may take, in the order of the tabs", () => {
    expect(approvalItems(sources, can("Lead"), "u-lead").map((i) => i.kind)).toEqual([
      "scan",
      "round",
      "letter",
      "schedule",
      "ai",
    ]);
    // A tester approves plans and schedules: no letter, no proposal.
    expect(approvalItems(sources, can("Tester"), "u-tester").map((i) => i.key)).toEqual([
      `scan:${AWAITING.id}`,
      "schedule:sch1",
    ]);
    expect(approvalItems(sources, can("Developer"), "u-dev")).toEqual([]);
  });

  it("leaves out what is no longer waiting", () => {
    expect(
      approvalItems(
        {
          scans: [{ ...AWAITING, status: "running" }],
          proposals: [{ ...rating, status: "applied" }],
          schedules: [schedule({ approval_problem: "" }), schedule({ id: "off", enabled: false })],
        },
        can("Lead"),
        "u-lead",
      ),
    ).toEqual([]);
  });

  it("keeps what waits for someone else apart, last, and does not count it", () => {
    const mine = { ...AWAITING, plan: { ...AWAITING.plan, second_approver_required: true } };
    const items = approvalItems(
      {
        scans: [mine],
        letters: [letter({ can_approve: false, cannot_approve_reason: "You uploaded this letter: another Lead or Admin approves it." })],
        schedules: [schedule({ second_approver_required: true, changed_by: "u-lead" })],
        proposals: [rating],
      },
      can("Lead"),
      // Riko asked for the plan; Dana changed the schedule and uploaded the letter.
      "u-lead",
    );
    expect(items.map((i) => [i.kind, i.waiting ?? null])).toEqual([
      ["scan", null],
      ["ai", null],
      ["letter", "You uploaded this letter: another Lead or Admin approves it."],
      ["schedule", "You last changed it: the approval policy needs someone else to approve it."],
    ]);
    expect(countByKind(items)).toEqual({ all: 2, scan: 1, round: 0, letter: 0, schedule: 0, ai: 1 });
    // Riko's own plan waits for Dana.
    const riko = approvalItems({ scans: [mine] }, can("Tester"), "u-tester");
    expect(riko[0]?.waiting).toBe(SECOND_PERSON);
    expect(countByKind(riko).all).toBe(0);
  });
});

describe("AI proposals", () => {
  it("say what a rating changes, from what the finding has now", () => {
    expect(proposalFacts(proposal({}), { priority: "p4", cvss4_score: 2.1 })).toEqual([
      { label: "Priority", value: "P4 → P2" },
      { label: "CVSS 4.0", value: "2.1 → 5.3 Medium" },
    ]);
  });

  it("know a rating that would change nothing", () => {
    expect(sameRating(proposal({}), { priority: "p2", cvss4_score: 5.3, severity: "medium" })).toBe(true);
    expect(sameRating(proposal({}), { priority: "p3", cvss4_score: 5.3, severity: "medium" })).toBe(false);
    expect(sameRating(proposal({ proposed: { false_positive: true } }), { priority: "p2", cvss4_score: 5.3, severity: "medium" })).toBe(
      false,
    );
  });

  it("say where an approved proposal goes, and its text", () => {
    expect(whereItGoes(proposal({}))).toBe("Approved, it becomes the finding's rating.");
    expect(whereItGoes(proposal({ agent: "remediation" }))).toBe("Approved, it becomes the finding's fix note.");
    const summary = proposal({
      agent: "reporter",
      proposed: {
        executive_summary: "Two issues stand out.\n\nThe critical one lets an outsider read files.",
        key_risks: ["1 open critical finding"],
        recommended_next_steps: ["Fix the critical first"],
      },
    });
    expect(proposalText(summary)).toEqual({
      paragraphs: ["Two issues stand out.", "The critical one lets an outsider read files."],
      lists: [
        { title: "Key risks", items: ["1 open critical finding"] },
        { title: "Next steps", items: ["Fix the critical first"] },
      ],
    });
  });

  it("name kinds in plain words", () => {
    expect(proposalKinds([proposal({}), proposal({}), proposal({ agent: "remediation" })])).toBe("2 ratings, 1 fix guidance");
  });
});
