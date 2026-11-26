import { describe, expect, it } from "vitest";

import { targetState, type TargetStateInput } from "./targetState";

const ready: TargetStateInput = {
  type: "web_app",
  status: "ready",
  verification_status: "verified",
  project_status: "active",
  window_open: true,
  actionable: true,
  gate_reasons: [],
};

describe("targetState", () => {
  it("is ready to scan when the gate lets it through", () => {
    const s = targetState(ready);
    expect(s).toMatchObject({ key: "ready", label: "Ready to scan", tone: "accent" });
    expect(s.reasons).toEqual(["Every authorization check passes."]);
  });

  it("names the first thing that blocks it, with the gate's own reasons", () => {
    const blocked = { ...ready, actionable: false, gate_reasons: ["Ownership not verified"] };
    expect(targetState({ ...blocked, verification_status: "pending" })).toMatchObject({
      key: "needs_verification",
      tone: "warning",
      reasons: ["Ownership not verified"],
    });
    expect(targetState({ ...blocked, project_status: "closed" }).label).toBe("Project closed");
    expect(targetState({ ...blocked, gate_reasons: [], window_open: false }).reasons).toEqual([
      "The project's authorization window is not open.",
    ]);
    expect(targetState({ ...blocked, status: "draft" }).key).toBe("not_marked_ready");
  });

  it("gives a mobile app no gate", () => {
    expect(targetState({ ...ready, type: "mobile_app", actionable: false }).key).toBe("app");
  });
});
