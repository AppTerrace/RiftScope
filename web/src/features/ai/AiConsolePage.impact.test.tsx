import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AiAgent, AiOversightRow, AiProposal, AiStats } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { AiConsolePage } from "./AiConsolePage";
import { minutesLabel, oversightCsv, waitLabel } from "./impact";

const STATUS = { enabled: true, mode: "heuristic", configured_mode: "heuristic", model_label: "Rules", offline: true, air_gapped: false, redact_pii: true, base_url_set: false, models_licensed: true, error: null };

const AGENTS: AiAgent[] = [
  { kind: "triage", title: "Triage", description: "Rate a finding.", subject_type: "finding", batchable: true, minutes_saved: 10 },
  { kind: "reporter", title: "Reporter", description: "Draft a summary.", subject_type: "project", batchable: false, minutes_saved: 45 },
];

const agentStats = (kind: "triage" | "reporter", over: Partial<AiStats["agents"][number]> = {}) => ({
  kind,
  proposed: 0,
  pending: 0,
  accepted: 0,
  rejected: 0,
  acceptance_rate: null,
  minutes_each: kind === "triage" ? 10 : 45,
  minutes_saved: 0,
  ...over,
});

const STATS: AiStats = {
  days: 30,
  since: "2026-10-14T00:00:00Z",
  proposed: 8,
  pending: 2,
  accepted: 5,
  rejected: 1,
  acceptance_rate: 0.8333,
  median_decision_minutes: 12.5,
  masked: 1042,
  kept_local: 8,
  sent_hosted: 0,
  input_tokens: 0,
  output_tokens: 0,
  minutes_saved: 130,
  agents: [
    agentStats("triage", { proposed: 7, pending: 2, accepted: 4, rejected: 1, acceptance_rate: 0.8, minutes_saved: 40 }),
    agentStats("reporter"),
  ],
};

const pending: AiProposal = {
  id: "p1",
  agent: "triage",
  status: "pending",
  subject_type: "finding",
  subject_id: "f1",
  project_id: "pr1",
  title: "High · CVSS 8.7 · P2",
  summary: "",
  proposed: {},
  rationale: "",
  mode: "heuristic",
  model: "builtin",
  redaction: {},
  usage: {},
  apply_ref: "",
  created_by_name: "Ana",
  reviewed_by_name: null,
  reviewed_at: null,
  decision_note: "",
  created_at: "2026-11-12T12:00:00Z",
};

/** The console's own requests; `extra` answers the rest (or overrides these). */
function consoleApi(extra: (method: string, path: string, body: unknown) => unknown = () => undefined) {
  const bodies: Record<string, unknown> = {};
  const calls = stubApi((method, path, body) => {
    if (method !== "GET") bodies[`${method} ${path}`] = body;
    const own = extra(method, path, body);
    if (own !== undefined) return own;
    if (path === "/ai") return STATUS;
    if (path === "/ai/agents") return AGENTS;
    if (path.startsWith("/ai/stats")) return STATS;
    if (path.startsWith("/ai/proposals")) return [pending];
    return undefined;
  });
  return { calls, bodies };
}

afterEach(() => vi.unstubAllGlobals());

describe("AiConsolePage · impact", () => {
  it("shows what was decided, what it saved and what was masked", async () => {
    consoleApi();
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"], url: "/admin/ai?tab=agents" });

    const figure = async (label: string) => (await screen.findByText(label)).parentElement!;
    const accepted = await figure("Accepted by a person");
    expect(await within(accepted).findByText("83%")).toBeInTheDocument();
    expect(within(accepted).getByText("5 of 6 decided · 2 waiting")).toBeInTheDocument();
    // An estimate, and it says what it multiplies.
    const saved = await figure("Time saved · estimate");
    expect(within(saved).getByText("2 hr 10 min")).toBeInTheDocument();
    expect(within(saved).getByText(/Accepted proposals × the minutes shown on each agent/)).toBeInTheDocument();
    expect(within(await figure("Time to a decision")).getByText("13 min")).toBeInTheDocument();
    const masked = await figure("Masked before any model");
    expect(within(masked).getByText("1,042")).toBeInTheDocument();
    expect(within(masked).getByText("All 8 answered on this installation")).toBeInTheDocument();
    // No model was paid for: no usage line.
    expect(screen.queryByText(/Model usage/)).not.toBeInTheDocument();

    // Each agent carries its own record, and the minutes the estimate uses.
    const agents = screen.getByRole("table", { name: "Agents" });
    const cells = (name: string) =>
      within(within(agents).getByText(name).closest("tr")!)
        .getAllByRole("cell")
        .map((c) => c.textContent);
    expect(cells("Triage")).toEqual(["TriageRate a finding.", "Finding", "7", "80%", "2", "10 min"]);
    expect(cells("Reporter")).toEqual(["ReporterDraft a summary.", "Project", "0", "—", "—", "45 min"]);
  });

  it("asks again when the period changes, and says when a hosted model answered", async () => {
    const { calls } = consoleApi((_m, path) =>
      path === "/ai/stats?days=7"
        ? { ...STATS, days: 7, proposed: 3, sent_hosted: 2, kept_local: 1, input_tokens: 12400, output_tokens: 3100 }
        : undefined,
    );
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"], url: "/admin/ai?tab=agents" });
    await screen.findByText("All 8 answered on this installation");

    await userEvent.click(screen.getByRole("radio", { name: "7 days" }));
    expect(await screen.findByText("2 of 3 answered by a hosted model")).toBeInTheDocument();
    expect(screen.getByText("Model usage: 12,400 tokens in · 3,100 out")).toBeInTheDocument();
    expect(calls).toContain("GET /ai/stats?days=7");
  });

  it("stays usable when the figures cannot be read", async () => {
    consoleApi((_m, path) => (path.startsWith("/ai/stats") ? new Response("{}", { status: 500 }) : undefined));
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    // What waits is decided as ever; the figures, on their own tab, say they failed.
    expect(await screen.findByRole("button", { name: "Approve" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /Agents/ }));
    expect(await screen.findByText(/The figures couldn't be loaded/)).toBeInTheDocument();
  });

  it("writes durations a person reads at a glance", () => {
    expect(minutesLabel(45)).toBe("45 min");
    expect(minutesLabel(120)).toBe("2 hr");
    expect(minutesLabel(200)).toBe("3 hr 20 min");
    expect(waitLabel(0.5)).toBe("30 s");
    expect(waitLabel(19)).toBe("19 min");
    expect(waitLabel(26 * 60 + 5)).toBe("26 hr 5 min");
    expect(waitLabel(3 * 24 * 60)).toBe("3 days");
  });
});

describe("AiConsolePage · oversight record", () => {
  const row: AiOversightRow = {
    id: "p1",
    created_at: "2026-11-12T12:00:00Z",
    agent: "triage",
    subject_type: "finding",
    subject_id: "f1",
    project: "Q4 External Assessment",
    title: "High · CVSS 8.7 · P2",
    mode: "anthropic",
    model: "claude-opus-5-5",
    left_installation: true,
    masked: 3,
    masked_kinds: "email: 1, jwt: 2",
    requested_by: "Ana",
    status: "rejected",
    decided_by: "Budi",
    decided_at: "2026-11-12T12:20:00Z",
    minutes_to_decision: 20,
    decision_note: "=HYPERLINK(\"http://evil.test\")",
    applied_as: "",
  };

  it("is a spreadsheet of who asked, what answered and who decided", () => {
    const [header, line] = oversightCsv([row]).trimEnd().split("\r\n");
    expect(header).toContain("Requested by,Answered by,Model,Left the installation");
    expect(line).toContain("Ana,hosted model,claude-opus-5-5,yes,3,\"email: 1, jwt: 2\",Rejected,Budi");
    // A note is a person's text, and a model's title sits beside it: neither runs as a formula.
    expect(line).toContain("\"'=HYPERLINK(\"\"http://evil.test\"\")\"");
  });

  it("lists what an outside assistant read or proposed through agent access, with the token", () => {
    const call: AiOversightRow = {
      ...row,
      id: "agent-41",
      source: "agent_access",
      agent: "get_finding",
      title: "",
      mode: "agent_access",
      model: "",
      masked: 2,
      masked_kinds: "jwt: 2",
      via_token: "rs_ab12cd",
      status: "read",
      decided_by: "",
      decided_at: null,
      minutes_to_decision: null,
      decision_note: "",
    };
    const [header, read, proposed] = oversightCsv([call, { ...call, id: "agent-42", agent: "plan_scan", status: "proposed" }])
      .trimEnd()
      .split("\r\n");
    expect(header!.endsWith("Proposal ID,API token")).toBe(true);
    expect(read).toContain("get_finding,");
    expect(read).toContain("Ana,the model of whoever connected (agent access),,yes,2,jwt: 2,Nothing to decide (read),");
    expect(read!.endsWith("agent-41,rs_ab12cd")).toBe(true);
    expect(proposed).toContain("plan_scan,");
    expect(proposed).toContain("Decided where it waits");
  });

  it("lists each question asked of a model, without its words and with nothing to decide", () => {
    const asked: AiOversightRow = {
      ...row,
      id: "ask-77",
      source: "ask",
      agent: "ask",
      subject_type: "project",
      subject_id: "pr1",
      title: "",
      mode: "self_hosted",
      model: "local-model",
      left_installation: false,
      masked: 1,
      masked_kinds: "cookie: 1",
      status: "answered",
      decided_by: "",
      decided_at: null,
      minutes_to_decision: null,
      decision_note: "",
    };
    const [, answered, stopped, failed] = oversightCsv([
      asked,
      { ...asked, id: "ask-78", status: "stopped" },
      { ...asked, id: "ask-79", status: "failed" },
    ])
      .trimEnd()
      .split("\r\n");
    expect(answered).toContain(
      "Ask (a question),,Q4 External Assessment,project pr1,Ana,self-hosted model,local-model,no,1,cookie: 1,Nothing to decide (an answer),",
    );
    expect(answered!.endsWith("ask-77,")).toBe(true);
    expect(stopped).toContain("Nothing to decide (stopped at a limit)");
    expect(failed).toContain("Nothing to decide (no answer)");
  });

  it("is offered to whoever reads the audit log, for the period on screen", async () => {
    const { calls } = consoleApi((_m, path) => (path.startsWith("/ai/oversight") ? [row] : undefined));
    const saved: Blob[] = [];
    vi.stubGlobal("URL", { ...URL, createObjectURL: (b: Blob) => (saved.push(b), "blob:x"), revokeObjectURL: () => {} });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "audit:read"] });

    await userEvent.click(await screen.findByRole("button", { name: "Oversight record" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(calls).toContain("GET /ai/oversight?days=30");
    expect(await saved[0]!.text()).toContain("Q4 External Assessment");
    click.mockRestore();
  });

  it("is not offered to someone who does not", async () => {
    consoleApi();
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"] });
    await screen.findByText(/^Oldest first/);
    expect(screen.queryByRole("button", { name: "Oversight record" })).not.toBeInTheDocument();
  });
});

describe("AiConsolePage · rejecting", () => {
  it("asks why, and sends the reason with the decision", async () => {
    const { bodies } = consoleApi((method, path) =>
      method === "POST" && path === "/ai/proposals/p1/reject" ? { ...pending, status: "rejected" } : undefined,
    );
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    const user = userEvent.setup({ pointerEventsCheck: 0 });

    await user.click(await screen.findByRole("button", { name: "Reject" }));
    const dialog = await screen.findByRole("dialog", { name: "Reject this proposal" });
    // Nothing is sent until the reviewer confirms.
    expect(bodies["POST /ai/proposals/p1/reject"]).toBeUndefined();
    await user.click(within(dialog).getByRole("button", { name: "The rating is wrong" }));
    await user.type(within(dialog).getByRole("textbox", { name: "Reason" }), ": no auth bypass shown");
    await user.click(within(dialog).getByRole("button", { name: "Reject proposal" }));

    await waitFor(() =>
      expect(bodies["POST /ai/proposals/p1/reject"]).toEqual({ note: "The rating is wrong: no auth bypass shown" }),
    );
  });

  it("does not need a reason", async () => {
    const { bodies } = consoleApi((method, path) =>
      method === "POST" && path === "/ai/proposals/p1/reject" ? { ...pending, status: "rejected" } : undefined,
    );
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    await user.click(await screen.findByRole("button", { name: "Reject" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Reject proposal" }));
    await waitFor(() => expect(bodies["POST /ai/proposals/p1/reject"]).toEqual({ note: "" }));
  });
});

describe("AiConsolePage · proposing", () => {
  const openDialog = async (user: ReturnType<typeof userEvent.setup>, agent: RegExp) => {
    await user.click(await screen.findByRole("button", { name: /Propose with AI/ }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("combobox", { name: "Agent" }));
    await user.click(await screen.findByRole("option", { name: agent }));
    return dialog;
  };

  it("proposes for a whole project, and says how many findings that is first", async () => {
    const { calls, bodies } = consoleApi((method, path) => {
      if (path === "/projects") return [{ id: "pr1", name: "Q4 External Assessment" }];
      if (path === "/targets") return [];
      if (path === "/ai/batch?agent=triage&project_id=pr1") return { eligible: 3 };
      if (method === "POST" && path === "/ai/batch") {
        return { created: [pending, pending], failed: [{ subject_id: "f9", error: "finding not found" }], eligible: 3, remaining: 1, stopped: "" };
      }
      return undefined;
    });
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"] });
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    const dialog = await openDialog(user, /Triage/);

    await user.click(within(dialog).getByRole("radio", { name: "A whole project" }));
    // Nothing can be generated before a project is chosen and counted.
    expect(within(dialog).getByRole("button", { name: "Generate proposals" })).toBeDisabled();
    await user.click(within(dialog).getByRole("combobox", { name: "Project" }));
    await user.click(await screen.findByRole("option", { name: "Q4 External Assessment" }));
    expect(await within(dialog).findByText(/3 open findings would get a proposal/)).toBeInTheDocument();
    expect(within(dialog).getByText(/nothing is approved for you/)).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "Propose for 3 findings" }));
    await waitFor(() =>
      expect(bodies["POST /ai/batch"]).toEqual({ agent: "triage", project_id: "pr1", limit: 25 }),
    );
    expect(calls).not.toContain("POST /ai/proposals");
  });

  it("offers a whole project only to an agent that can take one", async () => {
    consoleApi((_m, path) => (path === "/projects" || path === "/targets" ? [] : undefined));
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"] });
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    const dialog = await openDialog(user, /Reporter/);
    expect(within(dialog).queryByRole("radio", { name: "A whole project" })).not.toBeInTheDocument();
  });

  it("shows what the model would receive before anything is generated", async () => {
    const findings = [{ id: "f1", severity: "high", title: "SQL injection in the login form", cwe: "CWE-89" }];
    const { calls } = consoleApi((_m, path) => {
      if (path === "/projects" || path === "/targets") return [];
      if (path.startsWith("/findings")) {
        return new Response(JSON.stringify(findings), { headers: { "content-type": "application/json", "X-Total-Count": "1" } });
      }
      if (path === "/ai/preview?agent=triage&subject_id=f1") {
        return {
          agent: "triage",
          mode: "heuristic",
          model_called: false,
          leaves_installation: false,
          system: "You are a component of RiftScope",
          user: "Authorization: [REDACTED:auth_header]",
          calls: 1,
          redaction: { auth_header: 1, jwt: 2 },
        };
      }
      return undefined;
    });
    renderApp(<AiConsolePage />, { permissions: ["ai:propose"] });
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    const dialog = await openDialog(user, /Triage/);
    await user.click(await within(dialog).findByRole("combobox", { name: "Finding" }));
    await user.click(await screen.findByRole("option", { name: /SQL injection in the login form/ }));

    // Looking is a choice: the preview is not fetched until it is opened.
    expect(calls.some((c) => c.startsWith("GET /ai/preview"))).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: "See what the model receives" }));
    expect(await within(dialog).findByText("Authorization: [REDACTED:auth_header]")).toBeInTheDocument();
    expect(within(dialog).getByText(/No model is called/)).toBeInTheDocument();
    expect(within(dialog).getByText(/3 values masked: auth header 1, jwt 2\./)).toBeInTheDocument();
    expect(calls).not.toContain("POST /ai/proposals");
  });
});

describe("AiConsolePage · a compliance mapping", () => {
  const mapping: AiProposal = {
    ...pending,
    id: "c1",
    agent: "compliance",
    title: "2 controls · PCI DSS, ASVS",
    proposed: {
      controls: [
        { framework: "pci_dss", framework_label: "PCI DSS v4.0.1", control: "6.2.4", title: "Software is engineered to prevent common attacks", reason: "Injection is named there." },
        { framework: "owasp_asvs", framework_label: "OWASP ASVS 4.0.3", control: "V5.3", title: "Output encoding and injection prevention", reason: "" },
      ],
      not_in_catalog: 2,
      rationale: "SQL injection in a login form.",
    },
  };

  it("names every control it would write, and what was left out", async () => {
    consoleApi((_m, path) => (path.startsWith("/ai/proposals") ? [mapping] : undefined));
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });

    const pci = await screen.findByRole("list", { name: "PCI DSS v4.0.1" });
    expect(within(pci).getByText("6.2.4")).toBeInTheDocument();
    expect(within(pci).getByText("Injection is named there.")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "OWASP ASVS 4.0.3" })).getByText("V5.3")).toBeInTheDocument();
    expect(screen.getByText(/2 controls the model named are not in the catalog and were left out/)).toBeInTheDocument();
    expect(screen.getByText(/Approving replaces the finding's compliance mapping/)).toBeInTheDocument();
    // Shown as a list, not also as raw JSON under it.
    expect(screen.queryByText("not in catalog")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve" })).toBeInTheDocument();
  });

  it("says so when there is nothing to approve", async () => {
    consoleApi((_m, path) =>
      path.startsWith("/ai/proposals") ? [{ ...mapping, proposed: { controls: [], not_in_catalog: 1 } }] : undefined,
    );
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    expect(await screen.findByText(/proposes no control/)).toBeInTheDocument();
    expect(screen.getByText(/1 control the model named is not in the catalog and was left out/)).toBeInTheDocument();
    // The API refuses to approve a mapping with no control: only Reject is offered.
    expect(screen.getByText("Nothing to apply: reject it to close it.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reject" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
  });
});
