import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AiAgent, NamedProposal } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { AiConsolePage } from "./AiConsolePage";
import { proposes, subjectLink } from "./proposals";

// Many clicks through pickers and dialogs: room for a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const STATUS = {
  enabled: true,
  mode: "heuristic",
  configured_mode: "heuristic",
  model_label: "Built-in proposer",
  offline: true,
  air_gapped: false,
  redact_pii: false,
  base_url_set: false,
  models_licensed: true,
  error: null,
};

const AGENTS: AiAgent[] = [
  { kind: "triage", title: "Triage", description: "Rate a finding.", subject_type: "finding", batchable: true, minutes_saved: 10 },
  { kind: "reporter", title: "Reporter", description: "Draft a summary.", subject_type: "project", batchable: false, minutes_saved: 45 },
  { kind: "remediation", title: "Remediation", description: "Fix guidance.", subject_type: "finding", batchable: true, minutes_saved: 20 },
  { kind: "compliance", title: "Compliance", description: "Map controls.", subject_type: "finding", batchable: false, minutes_saved: 5 },
];

const minutesAgo = (n: number) => new Date(Date.now() - n * 60_000).toISOString();

const base = (over: Partial<NamedProposal>): NamedProposal => ({
  id: "p",
  agent: "triage",
  status: "pending",
  subject_type: "finding",
  subject_id: "f1",
  project_id: "pr1",
  title: "Medium · CVSS 5.3 · P3",
  summary: "",
  proposed: {},
  rationale: "",
  mode: "heuristic",
  model: "builtin",
  redaction: {},
  usage: {},
  apply_ref: "",
  created_by_name: "Priya Raman",
  reviewed_by_name: null,
  reviewed_at: null,
  decision_note: "",
  created_at: minutesAgo(12),
  subject_name: "Open redirect via parameter ‘next’",
  subject_target_id: "t1",
  subject_target_name: "Shipment tracking",
  project_name: "Shipment Tracking & Partner API",
  subject_now: { priority: "p3", cvss4_score: 5.3, severity: "medium", has_fix_note: false, compliance: [] },
  subject_before: {},
  no_change: false,
  ...over,
});

const SAME = base({
  id: "same",
  proposed: { priority: "p3", cvss4_score: 5.3, severity: "medium" },
  no_change: true,
});
const RAISE = base({
  id: "raise",
  subject_id: "f2",
  subject_name: "SQL injection in parameter ‘q’",
  subject_target_name: "Patient portal",
  project_id: "pr2",
  project_name: "Patient Portal Assessment",
  proposed: { priority: "p1", cvss4_score: 8.7, severity: "high" },
  created_at: minutesAgo(40),
});
const SUMMARY = base({
  id: "summary",
  agent: "reporter",
  subject_type: "project",
  subject_id: "pr1",
  subject_name: "Shipment Tracking & Partner API",
  subject_target_id: null,
  subject_target_name: "",
  title: "Executive summary",
  proposed: { executive_summary: "One.\n\nTwo.\n\nThree.\n\nFour.", key_risks: [] },
  subject_now: {},
});
const FIXED = base({
  id: "fixed",
  agent: "remediation",
  status: "applied",
  subject_name: "Known-vulnerable version: Apache/2.4.49",
  proposed: { permanent_fix: "Upgrade to 2.4.51 or later." },
  reviewed_by_name: "Daniel Reyes",
  reviewed_at: minutesAgo(5),
});
const DECLINED = base({
  id: "declined",
  agent: "compliance",
  status: "rejected",
  subject_name: "SQL injection in parameter ‘q’",
  proposed: { controls: [{ framework: "pci_dss", framework_label: "PCI DSS v4.0.1", control: "6.2.4" }] },
  reviewed_by_name: "Daniel Reyes",
  reviewed_at: minutesAgo(3),
  decision_note: "Maps to controls this project does not use",
});

function serve(proposals: NamedProposal[]) {
  const bodies: Record<string, unknown> = {};
  const calls = stubApi((method, path, body) => {
    if (method !== "GET") bodies[`${method} ${path}`] = body;
    if (path === "/ai") return STATUS;
    if (path === "/ai/agents") return AGENTS;
    if (path.startsWith("/ai/stats")) return new Response("{}", { status: 500 });
    if (path.startsWith("/ai/proposals?")) return proposals;
    if (method === "POST" && path.endsWith("/reject")) return { ...proposals[0], status: "rejected" };
    return undefined;
  });
  return { calls, bodies };
}

describe("AI agents · what waits", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says how the layer stands in one line", async () => {
    serve([SAME, RAISE, FIXED]);
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    const line = await screen.findByLabelText("AI status");
    await waitFor(() => expect(line).toHaveTextContent("Propose-only"));
    expect(line).toHaveTextContent("Built-in proposer, offline");
    expect(line).toHaveTextContent("Secrets masked before any model");
    expect(line).toHaveTextContent("2 waiting, oldest 40 min");
  });

  it("names and links what each proposal is about, who asked, how long it waits and what it would change", async () => {
    serve([SAME, RAISE, SUMMARY, FIXED]);
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });

    const table = await screen.findByRole("table", { name: "Waiting proposals" });
    expect(screen.getByRole("tab", { name: /^Waiting\s*3$/ })).toBeInTheDocument();
    const raise = within(table).getByRole("link", { name: "SQL injection in parameter ‘q’" }).closest("tr")!;
    expect(within(raise).getByRole("link", { name: "SQL injection in parameter ‘q’" })).toHaveAttribute("href", "/findings/f2");
    expect(raise).toHaveTextContent("finding · Patient portal");
    expect(raise).toHaveTextContent("Priya Raman");
    expect(raise).toHaveTextContent("40 min");
    expect(raise).toHaveTextContent("P3 · 5.3 → P1 · 8.7 · High");
    expect(within(raise).getByText("Triage")).toBeInTheDocument();
    // The oldest waits first.
    const rows = within(table).getAllByRole("link").map((a) => a.textContent);
    expect(rows[0]).toBe("SQL injection in parameter ‘q’");

    const summary = within(table).getByRole("link", { name: "Shipment Tracking & Partner API" }).closest("tr")!;
    expect(summary).toHaveTextContent("Executive summary · 4 paragraphs");
    expect(within(summary).getByRole("link", { name: "Shipment Tracking & Partner API" })).toHaveAttribute("href", "/projects/pr1");
  });

  it("offers Dismiss, not Approve, when approving would change nothing", async () => {
    const { bodies } = serve([SAME]);
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });

    const row = (await screen.findByRole("link", { name: "Open redirect via parameter ‘next’" })).closest("tr")!;
    expect(row).toHaveTextContent("No change: P3 · 5.3");
    expect(within(row).queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    expect(within(row).queryByRole("button", { name: "Reject" })).not.toBeInTheDocument();
    await userEvent.click(within(row).getByRole("button", { name: "Dismiss" }));
    await waitFor(() => expect(bodies["POST /ai/proposals/same/reject"]).toEqual({ note: "No change" }));
  });

  it("filters by agent and by project, and keeps the choice", async () => {
    serve([SAME, RAISE, SUMMARY]);
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    await screen.findByRole("table", { name: "Waiting proposals" });
    const user = userEvent.setup({ pointerEventsCheck: 0 });

    await user.click(screen.getByRole("combobox", { name: "Filter by agent" }));
    await user.click(await screen.findByRole("option", { name: "Reporter" }));
    expect(screen.getByRole("tab", { name: /^Waiting\s*1$/ })).toBeInTheDocument();
    expect(screen.queryByText("SQL injection in parameter ‘q’")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Clear" }));
    await user.click(screen.getByRole("combobox", { name: "Filter by project" }));
    await user.click(await screen.findByRole("option", { name: "Patient Portal Assessment" }));
    const table = screen.getByRole("table", { name: "Waiting proposals" });
    expect(within(table).getAllByRole("link")).toHaveLength(1);
    expect(within(table).getByRole("link", { name: "SQL injection in parameter ‘q’" })).toBeInTheDocument();
  });
});

describe("AI agents · what was decided", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows who decided, what changed, and why a proposal was rejected", async () => {
    serve([FIXED, DECLINED]);
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"], url: "/admin/ai?tab=decided" });

    const table = await screen.findByRole("table", { name: "Decided proposals" });
    const fixed = within(table).getByRole("link", { name: "Known-vulnerable version: Apache/2.4.49" }).closest("tr")!;
    expect(fixed).toHaveTextContent("Approved by Daniel Reyes");
    expect(fixed).toHaveTextContent("Fix note: “Upgrade to 2.4.51 or later.”");
    const declined = within(table).getByRole("link", { name: "SQL injection in parameter ‘q’" }).closest("tr")!;
    expect(declined).toHaveTextContent("Rejected by Daniel Reyes");
    expect(declined).toHaveTextContent("“Maps to controls this project does not use”");
    // Decided ones are closed until opened.
    expect(within(table).getAllByRole("button", { name: "Show details" })).toHaveLength(2);
  });
});

describe("proposes · before → after", () => {
  it("says what a rating, a fix and a mapping would change", () => {
    expect(proposes(RAISE)).toBe("P3 · 5.3 → P1 · 8.7 · High");
    expect(proposes(base({ proposed: { false_positive: true }, subject_now: { status: "open" } }))).toBe(
      "Open → False positive",
    );
    expect(proposes(base({ agent: "remediation", proposed: { summary: "Pin it." } }))).toBe("Fix note: none → “Pin it.”");
    expect(
      proposes(base({ agent: "remediation", proposed: { summary: "Pin it." }, subject_now: { has_fix_note: true } })),
    ).toBe("Fix note: kept, this added under it → “Pin it.”");
    expect(
      proposes(base({ agent: "compliance", proposed: { controls: [{ framework_label: "OWASP ASVS 4.0.3", control: "V5.3" }] } })),
    ).toBe("Compliance: none → OWASP ASVS 4.0.3 V5.3");
    // Decided: the rating it had when proposed, as recorded then.
    expect(
      proposes(base({ status: "applied", proposed: { priority: "p2", cvss4_score: 7.1, severity: "high" }, subject_before: { priority: "p4" } })),
    ).toBe("P4 → P2 · 7.1 · High");
  });

  it("links a subject that has no page of its own to its target", () => {
    expect(subjectLink(base({ subject_type: "pentest", subject_name: "Pentest of Shop", subject_target_id: "t9" }))).toEqual({
      name: "Pentest of Shop",
      context: "pentest · Shipment tracking",
      to: "/targets/t9",
    });
    expect(subjectLink(base({ subject_type: "scan", subject_id: "s1" })).to).toBe("/scans/s1");
  });
});
