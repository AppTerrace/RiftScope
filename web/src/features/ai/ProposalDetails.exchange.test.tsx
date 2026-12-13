import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AiExchange, NamedProposal } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { ProposalDetails } from "./ProposalDetails";

// What a proposal's model was sent and answered: shown, on request, to whoever
// manages the system, and read from the API only then.

const PROPOSAL: NamedProposal = {
  id: "p1",
  agent: "triage",
  status: "pending",
  subject_type: "finding",
  subject_id: "f1",
  project_id: "pr1",
  title: "Medium · CVSS 5.3 · P3",
  summary: "",
  proposed: { priority: "p3" },
  rationale: "",
  mode: "local",
  model: "a local model",
  redaction: {},
  usage: {},
  apply_ref: "",
  created_by_name: "Priya Raman",
  reviewed_by_name: null,
  reviewed_at: null,
  decision_note: "",
  created_at: new Date().toISOString(),
  subject_name: "Open redirect via parameter ‘next’",
  subject_target_id: "t1",
  subject_target_name: "Shipment tracking",
  project_name: "Shipment Tracking & Partner API",
  subject_now: { priority: "p4", cvss4_score: 5.3, severity: "medium", has_fix_note: false, compliance: [] },
  subject_before: {},
  no_change: false,
  has_exchange: true,
};

const HELD: AiExchange = {
  held: true,
  removed: false,
  prompt: "Rate this finding. [masked address]",
  answer: '{"priority": "p3"}',
  prompt_sha256: "ab".repeat(32),
  prompt_version: "triage/3",
  mode: "local",
  model: "a local model",
  seat: "triage",
};

afterEach(() => vi.unstubAllGlobals());

describe("what the model was sent", () => {
  it("is fetched only when a system manager opens it, and shows both texts", async () => {
    const calls = stubApi((method, path) =>
      method === "GET" && path === "/ai/proposals/p1/exchange" ? HELD : undefined,
    );
    renderApp(<ProposalDetails proposal={PROPOSAL} />, { permissions: ["system:manage"] });

    const open = screen.getByRole("button", { name: "Show what the model was sent" });
    expect(calls.filter((c) => c.includes("/exchange"))).toEqual([]);
    await userEvent.click(open);

    expect(await screen.findByText("Rate this finding. [masked address]")).toBeInTheDocument();
    expect(screen.getByText('{"priority": "p3"}')).toBeInTheDocument();
    expect(screen.getByText("ab".repeat(32))).toBeInTheDocument();
    expect(calls.filter((c) => c.includes("/exchange"))).toEqual(["GET /ai/proposals/p1/exchange"]);
  });

  it("says when the texts were removed, and keeps their digest", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/ai/proposals/p1/exchange"
        ? { ...HELD, held: false, removed: true, prompt: "", answer: "" }
        : undefined,
    );
    renderApp(<ProposalDetails proposal={PROPOSAL} />, { permissions: ["system:manage"] });
    await userEvent.click(screen.getByRole("button", { name: "Show what the model was sent" }));
    expect(await screen.findByText(/removed when the AI log's retention period passed/)).toBeInTheDocument();
    expect(screen.getByText("ab".repeat(32))).toBeInTheDocument();
  });

  it("is not offered to anyone else, nor where nothing was recorded", () => {
    stubApi(() => undefined);
    const { unmount } = renderApp(<ProposalDetails proposal={PROPOSAL} />, { permissions: ["ai:review"] });
    expect(screen.queryByRole("button", { name: "Show what the model was sent" })).toBeNull();
    unmount();
    renderApp(<ProposalDetails proposal={{ ...PROPOSAL, has_exchange: false }} />, {
      permissions: ["system:manage"],
    });
    expect(screen.queryByRole("button", { name: "Show what the model was sent" })).toBeNull();
  });
});
