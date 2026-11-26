import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AWAITING, PERMISSIONS, SCANS, letter, me, proposal, scan, schedule } from "@/features/home/fixtures";
import type { Role } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { usePendingApprovals } from "./usePendingApprovals";

function Badge() {
  const { count, isLoading } = usePendingApprovals();
  return <p>{isLoading ? "loading" : `pending ${count}`}</p>;
}

function badge(role: Role, { scans = [...SCANS, scan({ id: "s-round", status: "awaiting_approval", pentest_id: "pt1", round: 3 })] } = {}) {
  const calls = stubApi((_method, path) => {
    if (path === "/scans") return scans;
    if (path === "/ai/proposals?status=pending&limit=200") {
      return [proposal({ id: "p1" }), proposal({ id: "p2", agent: "round_designer", subject_id: "pt1" })];
    }
    if (path === "/letters?state=in_review") {
      return [letter({}), letter({ document_id: "d2", can_approve: false, cannot_approve_reason: "You uploaded this letter." })];
    }
    if (path === "/schedules?state=awaiting_approval") return [schedule({})];
    return undefined;
  });
  renderApp(<Badge />, { permissions: PERMISSIONS[role], user: me(role) });
  return calls;
}

describe("usePendingApprovals", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("counts every decision a lead may take: plans, rounds, letters, schedules and proposals", async () => {
    badge("Lead");
    // Two plans (one a pentest round), two proposals, one letter (the other is
    // theirs, so another reviewer's) and one schedule.
    expect(await screen.findByText("pending 6")).toBeInTheDocument();
    expect(AWAITING.status).toBe("awaiting_approval");
  });

  it("counts only plans and schedules for a tester, and asks for nothing else", async () => {
    const calls = badge("Tester");
    expect(await screen.findByText("pending 3")).toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/proposals") || c.includes("/letters"))).toBe(false);
  });

  it("does not count a plan of theirs that waits for a second approver", async () => {
    badge("Tester", { scans: [scan({ ...AWAITING, plan: { ...AWAITING.plan, second_approver_required: true } })] });
    // Riko asked for the plan: only the schedule is theirs to decide.
    expect(await screen.findByText("pending 1")).toBeInTheDocument();
  });

  it("is 0 for a role that decides nothing, without asking the API", async () => {
    const calls = badge("Developer");
    expect(await screen.findByText("pending 0")).toBeInTheDocument();
    expect(calls).toEqual([]);
  });
});
