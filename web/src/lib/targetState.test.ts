/* One answer to "can this target be scanned now?": the chip's words, the
   Targets list's filter it falls under, and who can lift what stands in the way. */
import { describe, expect, it } from "vitest";

import { stateFix, targetState, type TargetStateInput } from "./targetState";

const READY: TargetStateInput = {
  type: "web_app",
  status: "ready",
  verification_status: "verified",
  project_status: "active",
  window_open: true,
  actionable: true,
  gate_reasons: [],
};

const blocked = (over: Partial<TargetStateInput>): TargetStateInput => ({
  ...READY,
  actionable: false,
  gate_reasons: ["A reason"],
  ...over,
});

describe("targetState", () => {
  it("says each state in the chips' words, and puts every state under one of four filters", () => {
    const cases: [TargetStateInput, string, string][] = [
      [READY, "Ready to scan", "ready"],
      [blocked({ verification_status: "unverified", status: "draft" }), "Needs verification", "needs_verification"],
      [blocked({ verification_status: "pending", status: "draft" }), "Needs verification", "needs_verification"],
      [blocked({ verification_status: "pending_review", status: "draft" }), "Letter in review", "letter_in_review"],
      [blocked({ type: "mobile_app" }), "Static analysis only", "not_scannable"],
      [blocked({ project_status: "closed" }), "Project closed", "not_scannable"],
      [blocked({ project_status: "draft" }), "Project not active", "not_scannable"],
      [blocked({ window_open: false }), "Outside its window", "not_scannable"],
      [blocked({ roe_gaps: ["port_scans"] }), "Not covered by the RoE", "not_scannable"],
      [blocked({ status: "draft" }), "Not marked ready", "not_scannable"],
      [blocked({}), "Not scannable", "not_scannable"],
    ];
    for (const [t, label, filter] of cases) {
      expect(targetState(t)).toMatchObject({ label, filter });
    }
  });

  it("puts a closed project before a letter in review: nothing lifts a closed project", () => {
    const t = blocked({ project_status: "closed", verification_status: "pending_review" });
    expect(targetState(t).key).toBe("project_closed");
  });

  it("is ready to scan when the gate lets it through", () => {
    const s = targetState(READY);
    expect(s).toMatchObject({ key: "ready", label: "Ready to scan", tone: "accent" });
    expect(s.reasons).toEqual(["Every authorization check passes."]);
  });

  it("names the first thing that blocks it, with the gate's own reasons", () => {
    const b = { ...READY, actionable: false, gate_reasons: ["Ownership not verified"] };
    expect(targetState({ ...b, verification_status: "pending" })).toMatchObject({
      key: "needs_verification",
      tone: "warning",
      reasons: ["Ownership not verified"],
    });
    expect(targetState({ ...b, project_status: "closed" }).label).toBe("Project closed");
    expect(targetState({ ...b, gate_reasons: [], window_open: false }).reasons).toEqual([
      "The project's authorization window is not open.",
    ]);
    expect(targetState({ ...b, status: "draft" }).key).toBe("not_marked_ready");
  });

  it("gives a mobile app no gate", () => {
    expect(targetState({ ...READY, type: "mobile_app", actionable: false }).key).toBe("app");
  });

  it("keeps the gate's own words as the reasons, and says something where it gave none", () => {
    expect(targetState(blocked({ gate_reasons: ["Target is not marked ready"], status: "draft" })).reasons).toEqual([
      "Target is not marked ready",
    ]);
    expect(targetState(READY).reasons).toEqual(["Every authorization check passes."]);
  });
});

describe("stateFix", () => {
  const t = { id: "t1", project_id: "p1" };
  const holds = (...permissions: string[]) => (p: string) => permissions.includes(p);

  it("names who lifts it, and gives the reader the way only where they may", () => {
    expect(stateFix(t, "needs_verification", holds("targets:verify"))).toEqual({
      who: "A Lead or Admin verifies it",
      action: { label: "Verify", to: "/targets/t1?tab=settings" },
    });
    expect(stateFix(t, "needs_verification", holds()).action).toBeNull();
    expect(stateFix(t, "roe_not_covered", holds("projects:manage"))).toEqual({
      who: "If the signed RoE covers it, a Lead or Admin records that on the project",
      action: { label: "Project settings", to: "/projects/p1?tab=settings" },
    });
    expect(stateFix(t, "not_marked_ready", holds("targets:manage")).action?.label).toBe("Mark ready");
    expect(stateFix(t, "ready", holds("scans:run")).action).toEqual({
      label: "New scan",
      to: "/scans?new=1&target=t1",
    });
    // What is over has nothing to lift.
    expect(stateFix(t, "project_closed", holds("projects:manage"))).toEqual({ who: null, action: null });
  });

  it("lets only a second reviewer review a letter, and names who sent it", () => {
    const letter = { ...t, letter_uploaded_by_name: "Priya Raman" };
    expect(stateFix({ ...letter, can_approve_letter: false }, "letter_in_review", holds("targets:verify"))).toEqual({
      who: "Uploaded by Priya Raman · a second Lead or Admin approves it",
      action: null,
    });
    expect(stateFix({ ...letter, can_approve_letter: true }, "letter_in_review", holds()).action?.label).toBe(
      "Review the letter",
    );
  });
});
