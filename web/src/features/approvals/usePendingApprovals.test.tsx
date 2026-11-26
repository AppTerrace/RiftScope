import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AWAITING, PERMISSIONS, SCANS, me, proposal, scan } from "@/features/home/fixtures";
import type { Role } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { usePendingApprovals } from "./usePendingApprovals";

function Badge() {
  const { count, isLoading } = usePendingApprovals();
  return <p>{isLoading ? "loading" : `pending ${count}`}</p>;
}

function badge(role: Role) {
  const calls = stubApi((_method, path) => {
    if (path === "/scans") return [...SCANS, scan({ id: "s-round", status: "awaiting_approval", pentest_id: "pt1", round: 3 })];
    if (path === "/ai/proposals?status=pending&limit=200") {
      return [proposal({ id: "p1" }), proposal({ id: "p2", agent: "round_designer", subject_id: "pt1" })];
    }
    return undefined;
  });
  renderApp(<Badge />, { permissions: PERMISSIONS[role], user: me(role) });
  return calls;
}

describe("usePendingApprovals", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("counts the plans and the proposals a lead may decide", async () => {
    badge("Lead");
    // Two plans waiting (one a pentest round), two proposals.
    expect(await screen.findByText("pending 4")).toBeInTheDocument();
    expect(AWAITING.status).toBe("awaiting_approval");
  });

  it("counts only the plans for a tester, who may not accept a proposal, and does not ask for proposals", async () => {
    const calls = badge("Tester");
    expect(await screen.findByText("pending 2")).toBeInTheDocument();
    expect(calls.some((c) => c.includes("/ai/proposals"))).toBe(false);
  });

  it("is 0 for a role that decides nothing, without asking the API", async () => {
    const calls = badge("Developer");
    expect(await screen.findByText("pending 0")).toBeInTheDocument();
    expect(calls).toEqual([]);
  });
});
