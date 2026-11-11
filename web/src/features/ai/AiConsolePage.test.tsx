import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AiProposal, ProposalStatus } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { AiConsolePage } from "./AiConsolePage";

const proposal = (id: string, status: ProposalStatus, title: string): AiProposal => ({
  id,
  agent: "triage",
  status,
  subject_type: "finding",
  subject_id: "f1",
  project_id: "p1",
  title,
  summary: "",
  proposed: {},
  rationale: "",
  mode: "heuristic",
  model: "rules",
  redaction: {},
  usage: {},
  apply_ref: "",
  created_by_name: "Ana",
  reviewed_by_name: null,
  reviewed_at: null,
  decision_note: "",
  created_at: "2026-10-27T12:00:00Z",
});

describe("AiConsolePage · proposal tabs", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists under a tab exactly the proposals its count promises", async () => {
    stubApi((_method, path) => {
      if (path === "/ai") {
        return { enabled: true, mode: "heuristic", configured_mode: "heuristic", model_label: "Rules", offline: true, air_gapped: false, redact_pii: true, base_url_set: false, error: null };
      }
      if (path === "/ai/agents") return [];
      if (path.startsWith("/ai/proposals")) {
        return [
          proposal("a", "pending", "Waiting for review"),
          proposal("b", "applied", "Priority written to the finding"),
          proposal("c", "approved", "Advisory summary accepted"),
          proposal("d", "rejected", "Declined suggestion"),
        ];
      }
      return undefined;
    });
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"] });

    await screen.findByText("Waiting for review");
    // The tab's count: the applied proposal and the approved (advisory) one.
    await userEvent.click(screen.getByRole("radio", { name: /^Approved\s*2$/ }));
    expect(screen.getByText("Priority written to the finding")).toBeInTheDocument();
    expect(screen.getByText("Advisory summary accepted")).toBeInTheDocument();
    expect(screen.queryByText("Waiting for review")).not.toBeInTheDocument();
    expect(screen.queryByText("Declined suggestion")).not.toBeInTheDocument();
  });
});
