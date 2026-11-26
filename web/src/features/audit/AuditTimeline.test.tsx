import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp, stubApi } from "@/test/harness";
import { AuditTimeline } from "./AuditTimeline";

const entry = {
  id: 3,
  created_at: "2026-11-17T04:04:00Z",
  actor_email: "daniel@example.test",
  actor_name: "Daniel Reyes",
  action: "target.verify.letter_approve",
  entity_type: "target",
  entity_id: "t1",
  project_id: "p1",
  target_id: "t1",
  entity_name: "Patient portal",
  target_name: "Patient portal",
  project_name: "Q4",
  details: { document_id: "d1" },
  hash: "h",
};

describe("AuditTimeline · a target's activity", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("tells what happened as sentences, in the Audit log's words, and searches", async () => {
    const calls = stubApi((_method, path) =>
      path.startsWith("/audit?") ? { items: [entry], total: 1, limit: 10, offset: 0 } : undefined,
    );
    renderApp(<AuditTimeline targetId="t1" />, { permissions: ["audit:read"] });

    const list = await screen.findByRole("list", { name: "Activity" });
    expect(list).toHaveTextContent("Daniel Reyes approved the signed letter for Patient portal");
    expect(within(list).getByRole("link", { name: "Patient portal" })).toHaveAttribute("href", "/targets/t1");
    // No raw ids among the details.
    expect(list).not.toHaveTextContent("d1");

    await userEvent.type(screen.getByRole("searchbox", { name: "Search this target's activity" }), "letter");
    await waitFor(() => expect(calls.some((c) => c.includes("target_id=t1") && c.includes("q=letter"))).toBe(true));
  });
});
