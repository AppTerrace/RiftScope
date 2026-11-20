import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AiConsolePage } from "@/features/ai/AiConsolePage";
import type { InputTestCase, Scan, ScanInput } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { PlanAgainButton } from "./ScanActions";
import { InputTestResults, PlannedInputTests, ScanInputs } from "./ScanInputs";

const input = (over: Partial<ScanInput>): ScanInput => ({
  key: over.name ?? "k",
  page: "https://shop.example/signup",
  name: "",
  tag: "input",
  kind: "text",
  form_method: "POST",
  form_action: "https://shop.example/signup",
  submit: "http",
  label: "",
  placeholder: "",
  required: false,
  pattern: "",
  minlength: null,
  maxlength: null,
  min: "",
  max: "",
  step: "",
  readonly: false,
  disabled: false,
  visible: true,
  autocomplete: "",
  inputmode: "",
  options: [],
  source: "html",
  pages: 1,
  ...over,
});

const scanWith = (engines: Scan["engines"], plan: Scan["plan"] = {}): Scan =>
  ({
    id: "s1",
    status: "completed",
    engines,
    plan,
  }) as unknown as Scan;

const INPUTS = [
  input({ name: "email", kind: "email", label: "Email", required: true, maxlength: 40 }),
  input({ name: "age", kind: "number", min: "18", max: "120" }),
  input({ name: "", key: "q", kind: "text", placeholder: "Search", form_method: "", form_action: "", submit: "script" }),
];

describe("scan detail · the inputs a crawl found", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists each input with the rules its page states and how it is sent", () => {
    renderApp(<ScanInputs scan={scanWith({ crawl: { available: true, findings: 0, detail: "", inputs: INPUTS } })} />);
    const rows = within(screen.getByRole("list", { name: "Inputs" })).getAllByRole("listitem");
    expect(rows).toHaveLength(3);
    expect(within(rows[0]!).getByText("required · at most 40 chars")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("POST /signup")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("18 to 120")).toBeInTheDocument();
    // An input the page's script sends: listed, not the engine's to send.
    expect(within(rows[2]!).getByText("(no name)")).toBeInTheDocument();
    expect(within(rows[2]!).getByText("script")).toBeInTheDocument();
    // Without the permission to ask the AI, there is nothing to press.
    expect(screen.queryByRole("button", { name: /Propose input tests/ })).not.toBeInTheDocument();
  });

  it("asks the AI to design tests for this scan's inputs, and says where to review them", async () => {
    let asked: unknown = null;
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/ai/proposals") {
        asked = body;
        return { id: "p1", title: "Input tests — 6 test(s) on 2 input(s) of 1 form(s)" };
      }
      return undefined;
    });
    renderApp(<ScanInputs scan={scanWith({ crawl: { available: true, findings: 0, detail: "", inputs: INPUTS } })} />, {
      permissions: ["ai:propose"],
    });
    await userEvent.click(screen.getByRole("button", { name: /Propose input tests/ }));
    expect(await screen.findByRole("status")).toHaveTextContent("Proposed: Input tests — 6 test(s)");
    expect(asked).toEqual({ agent: "input_tests", subject_id: "s1" });
    expect(screen.getByRole("link", { name: "Review it in the AI console" })).toHaveAttribute("href", "/system/ai");
  });

  it("offers nothing to propose when no input can be sent by the engine", () => {
    const scripted = [input({ name: "q", submit: "script" })];
    renderApp(<ScanInputs scan={scanWith({ crawl: { available: true, findings: 0, detail: "", inputs: scripted } })} />, {
      permissions: ["ai:propose"],
    });
    expect(screen.queryByRole("button", { name: /Propose input tests/ })).not.toBeInTheDocument();
  });

  it("says nothing for a scan that found no inputs", () => {
    const { container } = renderApp(<ScanInputs scan={scanWith({})} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("scan detail · input tests", () => {
  it("shows each test, what was sent and how the server answered", () => {
    const cases: InputTestCase[] = [
      { key: "a", name: "age", test: "below_min", method: "POST", action: "/signup", value: "17", outcome: "accepted", why: "answered 200, as the valid submission was, with no refusal", status: 200 },
      { key: "e", name: "email", test: "wrong_type", method: "POST", action: "/signup", value: "not-an-email", outcome: "refused", why: "the answer has words of refusal", status: 200 },
      { key: "r", name: "reason", test: "special_characters", method: "POST", action: "/account/delete", value: "", outcome: "not_sent", why: 'the form is named for what sending it does ("delete")' },
    ];
    renderApp(<InputTestResults scan={scanWith({ input_validation: { available: true, findings: 1, detail: "", cases } })} />);
    const rows = within(screen.getByRole("list", { name: "Input tests" })).getAllByRole("listitem");
    expect(within(rows[0]!).getByText("Accepted")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("Below the minimum")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("17")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("Refused")).toBeInTheDocument();
    expect(within(rows[2]!).getByText("Not sent")).toBeInTheDocument();
    expect(screen.getByText(/2 of 3 tests sent; 1 got an answer the page would not give/)).toBeInTheDocument();
  });

  it("shows the approver which fields of which forms the plan sends, and what it leaves out", () => {
    renderApp(
      <PlannedInputTests
        plan={{
          input_tests: {
            forms: [
              {
                page: "https://shop.example/signup",
                method: "POST",
                action: "https://shop.example/signup",
                cases: [
                  { key: "a", name: "age", test: "below_min" },
                  { key: "a", name: "age", test: "above_max" },
                  { key: "p", name: "plan", test: "not_an_option" },
                ],
              },
            ],
            left_out: [{ key: "q", name: "q", test: "too_long", reason: "the form is sent by POST" }],
          },
        }}
      />,
    );
    expect(screen.getByText("Input tests · 3 on 1 form")).toBeInTheDocument();
    expect(screen.getByText(/Below the minimum, Above the maximum/)).toBeInTheDocument();
    expect(screen.getByText(/1 test left out: the form is sent by POST/)).toBeInTheDocument();
  });
});

describe("AI console · an input-test design", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows each input's purpose, risk and tests before anyone approves", async () => {
    const design = {
      id: "d1",
      agent: "input_tests",
      status: "pending",
      subject_type: "scan",
      subject_id: "s1",
      project_id: "p1",
      title: "Input tests — 3 test(s) on 2 input(s) of 1 form(s)",
      summary: "Amounts first.",
      proposed: {
        inputs: [
          { key: "a", name: "age", kind: "number", method: "POST", path: "/signup", purpose: "an age", risk: "high", tests: ["below_min", "above_max"], why: "A minor could sign up." },
          { key: "p", name: "plan", kind: "select", method: "POST", path: "/signup", purpose: "a choice of option", risk: "medium", tests: ["not_an_option"], values: { not_an_option: "enterprise" } },
        ],
        tests_total: 3,
        forms_total: 1,
        post_forms: 1,
        post_forms_authorized: false,
        notes: [],
      },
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
      created_at: "2026-11-20T12:00:00Z",
    } as unknown as AiProposal;
    stubApi((_method, path) => {
      if (path === "/ai") {
        return { enabled: true, mode: "heuristic", configured_mode: "heuristic", model_label: "Rules", offline: true, air_gapped: false, redact_pii: true, base_url_set: false, error: null };
      }
      if (path === "/ai/agents") return [];
      if (path.startsWith("/ai/proposals")) return [design];
      return undefined;
    });
    renderApp(<AiConsolePage />, { permissions: ["ai:propose", "ai:approve"] });
    const list = await screen.findByRole("list", { name: "Proposed input tests" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(within(items[0]!).getByText("an age")).toBeInTheDocument();
    expect(within(items[0]!).getByText("high")).toBeInTheDocument();
    expect(within(items[0]!).getByText("Above the maximum")).toBeInTheDocument();
    expect(within(items[1]!).getByText("Choice not offered")).toHaveAttribute("title", "sends: enterprise");
    expect(screen.getByText(/Forms sent by POST are left out/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve" })).toBeInTheDocument();
  });
});

describe("scan detail · planning input tests again", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("plans the same tests again, and says when that sends forms by POST", async () => {
    let asked: unknown = null;
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/targets/t1/scans") {
        asked = body;
        return { id: "s2" };
      }
      return undefined;
    });
    const scan = {
      id: "s1",
      target_id: "t1",
      status: "completed",
      profile: "full",
      intensity: "active",
      destructive: true,
      engines: {},
      plan: {
        test_classes: ["input_validation"],
        input_tests: {
          forms: [{ page: "https://shop.example/signup", method: "POST", action: "https://shop.example/signup", cases: [] }],
        },
      },
    } as unknown as Scan;
    renderApp(<PlanAgainButton scan={scan} />, { permissions: ["scans:run"] });
    await userEvent.click(screen.getByRole("button", { name: "Plan again, POST forms included" }));
    await vi.waitFor(() =>
      expect(asked).toEqual({ profile: "full", intensity: "active", destructive: true, input_tests_from: "s1" }),
    );
  });
});
