import { describe, expect, it } from "vitest";

import { AWAITING, PERMISSIONS, proposal } from "@/features/home/fixtures";
import { approvalItems, planFacts, proposalFacts, proposalKinds } from "./items";

const can = (role: keyof typeof PERMISSIONS) => (p: string) => PERMISSIONS[role].includes(p);

describe("planFacts", () => {
  it("says a plan that changes nothing sends only reads, and holds it to its budget and engine times", () => {
    expect(
      planFacts(
        { test_classes: ["security_headers", "nuclei", "zap"], max_requests: 5000, nuclei_timeout_seconds: 3600, zap_timeout_seconds: 900 },
        false,
      ),
    ).toEqual([
      { label: "Sends", value: "GET, HEAD, OPTIONS" },
      { label: "Changes to the target", value: "None", tone: "safe" },
      { label: "Limits", value: "5,000 requests + Nuclei 60 min + ZAP 15 min" },
    ]);
  });

  it("names what a state-changing plan does to the target", () => {
    const [sends, changes, limits] = planFacts(
      { test_classes: ["security_headers"], destructive_classes: ["brute_force", "file_upload_abuse", "active_sql_injection"], estimated_requests: 12000 },
      true,
    );
    expect(sends).toEqual({ label: "Sends", value: "State-changing requests too", tone: "danger" });
    expect(changes).toEqual({
      label: "Changes to the target",
      value: "Wrong sign-ins: an account may lock; small test files left behind and 1 more",
      tone: "danger",
    });
    expect(limits).toEqual({ label: "Limits", value: "Up to 12,000 requests" });
  });

  it("counts a range's connection attempts, not requests", () => {
    expect(planFacts({ test_classes: ["host_discovery", "network_services"], estimated_requests: 2560 }, false)).toEqual([
      { label: "Sends", value: "TCP connections only" },
      { label: "Changes to the target", value: "None", tone: "safe" },
      { label: "Limits", value: "Up to 2,560 connection attempts" },
    ]);
  });
});

describe("approvalItems", () => {
  const rating = proposal({ id: "p1" });
  const round = proposal({ id: "p2", agent: "round_designer" });

  it("gives each role the decisions it may take", () => {
    const lead = approvalItems([AWAITING], [rating, round], can("Lead"));
    expect(lead.map((i) => i.kind)).toEqual(["scan", "round", "ai"]);
    expect(approvalItems([AWAITING], [rating, round], can("Tester")).map((i) => i.key)).toEqual([`scan:${AWAITING.id}`]);
    expect(approvalItems([AWAITING], [rating, round], can("Developer"))).toEqual([]);
  });

  it("leaves out what is no longer waiting", () => {
    expect(approvalItems([{ ...AWAITING, status: "running" }], [{ ...rating, status: "applied" }], can("Lead"))).toEqual([]);
  });
});

describe("proposalFacts", () => {
  it("says what a rating changes, from what the finding has now", () => {
    expect(proposalFacts(proposal({}), { priority: "p4", cvss4_score: 2.1 })).toEqual([
      { label: "Priority", value: "P4 → P2" },
      { label: "CVSS 4.0", value: "2.1 → 5.3 Medium" },
    ]);
  });

  it("names kinds in plain words", () => {
    expect(proposalKinds([proposal({}), proposal({}), proposal({ agent: "remediation" })])).toBe("2 ratings, 1 fix guidance");
  });
});
