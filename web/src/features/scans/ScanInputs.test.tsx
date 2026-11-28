import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AiConsolePage } from "@/features/ai/AiConsolePage";
import type { InputTestCase, Scan, ScanInput } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { PlanAgainButton } from "./ScanActions";
import { ScanDetailDialog } from "./ScanDetailDialog";
import { FoundSpecification, SeenApi, InputTestResults, PlannedInputTests, ScanInputs } from "./ScanInputs";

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
  input({ name: "website", key: "hp", visible: false }),
  input({ name: "user", key: "login", form_action: "https://shop.example/login" }),
  input({ name: "", key: "q", id: "site-search", placeholder: "Search", form_method: "", form_action: "", submit: "script" }),
];
const TESTS = { email: ["required_empty", "too_long", "wrong_type"], age: ["wrong_type", "below_min", "above_max"] };
const UNTESTED = { hp: "kept from visitors", login: "a login: brute force's to test" };
const CRAWLED = { crawl: { available: true, findings: 0, detail: "", inputs: { found: 5, http: 4, script: 1 } } };

/** The inventory is not on the scan: it is asked for when the section shows. */
function serveInventory(inputs = INPUTS, tests: Record<string, string[]> = TESTS, more?: (method: string, path: string, body: unknown) => unknown) {
  return stubApi((method, path, body) => {
    if (method === "GET" && path === "/scans/s1/inputs") return { inputs, truncated: false, tests, untested: UNTESTED };
    return more?.(method, path, body);
  });
}

describe("scan detail · the inputs a crawl found", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reads the inventory when shown, and lists each input with its rules and its tests", async () => {
    const calls = serveInventory();
    renderApp(<ScanInputs scan={scanWith(CRAWLED)} />);
    const rows = within(await screen.findByRole("list", { name: "Inputs" })).getAllByRole("listitem");
    expect(calls).toEqual(["GET /scans/s1/inputs"]);
    expect(rows).toHaveLength(5);
    expect(within(rows[0]!).getByText("required · at most 40 chars")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("POST /signup")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("3 tests")).toHaveAttribute(
      "title",
      "Empty required field, Longer than allowed, Wrong type",
    );
    expect(within(rows[1]!).getByText("18 to 120")).toBeInTheDocument();
    // Why an input has no test is said in the engine's own words: a field the
    // page keeps from its visitors, a login that is another class's to test.
    expect(within(rows[2]!).getByText("kept from visitors")).toBeInTheDocument();
    expect(within(rows[3]!).getByText("a login")).toHaveAttribute("title", "a login: brute force's to test");
    // An input the page's script sends: listed by its id, not the engine's to send.
    expect(within(rows[4]!).getByText("#site-search")).toBeInTheDocument();
    expect(within(rows[4]!).getByText("script")).toBeInTheDocument();
    expect(screen.getByText(/2 of them are sent by a form the engine can send/)).toBeInTheDocument();
    // Without the permission to ask the AI, there is nothing to press.
    expect(screen.queryByRole("button", { name: /Propose input tests/ })).not.toBeInTheDocument();
  });

  it("asks the AI to design tests for this scan's inputs, and says where to review them", async () => {
    let asked: unknown = null;
    serveInventory(INPUTS, TESTS, (method, path, body) => {
      if (method === "POST" && path === "/ai/proposals") {
        asked = body;
        return { id: "p1", title: "Input tests — 6 test(s) on 2 input(s) of 1 form(s)" };
      }
      return undefined;
    });
    renderApp(<ScanInputs scan={scanWith(CRAWLED)} />, { permissions: ["ai:propose"] });
    await userEvent.click(await screen.findByRole("button", { name: /Propose input tests/ }));
    expect(await screen.findByRole("status")).toHaveTextContent("Proposed: Input tests — 6 test(s)");
    expect(asked).toEqual({ agent: "input_tests", subject_id: "s1" });
    expect(screen.getByRole("link", { name: "Review it under AI agents" })).toHaveAttribute("href", "/admin/ai");
  });

  it("lists a field without a name by the handle the browser gave it, and says it has none", async () => {
    const nameless = input({
      name: "@label:Display name",
      handle: "@label:Display name",
      key: "dn",
      label: "Display name",
      maxlength: 20,
      submit: "script",
    });
    serveInventory([nameless], { dn: ["too_long"] });
    renderApp(<ScanInputs scan={scanWith(CRAWLED)} />);
    const rows = within(await screen.findByRole("list", { name: "Inputs" })).getAllByRole("listitem");
    expect(within(rows[0]!).getByText("@label:Display name")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("text · no name · Display name")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("1 test")).toBeInTheDocument();
  });

  it("offers nothing to propose when no input has a test that applies", async () => {
    serveInventory([input({ name: "q", submit: "script" })], {});
    renderApp(<ScanInputs scan={scanWith(CRAWLED)} />, { permissions: ["ai:propose"] });
    await screen.findByRole("list", { name: "Inputs" });
    expect(screen.queryByRole("button", { name: /Propose input tests/ })).not.toBeInTheDocument();
  });

  it("asks for nothing, and says nothing, for a scan that found no inputs", () => {
    const calls = stubApi(() => undefined);
    const { container } = renderApp(<ScanInputs scan={scanWith({})} />);
    expect(container).toBeEmptyDOMElement();
    expect(calls).toEqual([]);
  });
});

describe("scan detail · input tests", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows each test, what was sent and how the server answered", () => {
    const cases: InputTestCase[] = [
      { key: "a", name: "age", test: "below_min", method: "POST", action: "/signup", value: "17", outcome: "accepted", why: "answered 302 and led to /welcome, as the valid submission was, unrefused", status: 302 },
      { key: "e", name: "email", test: "wrong_type", method: "POST", action: "/signup", value: "not-an-email", outcome: "refused", why: "the form is shown again", status: 200 },
      { key: "n", name: "email", test: "too_long", method: "POST", action: "/newsletter", value: "", outcome: "inconclusive", why: "the valid submission was refused as well" },
      { key: "q", name: "q", test: "special_characters", method: "GET", action: "/search", value: "rs12ab'\"<x>ba21sr", outcome: "handled", why: "no failure, and the value did not come back as it was sent", status: 200 },
      { key: "r", name: "reason", test: "special_characters", method: "POST", action: "/account/delete", value: "", outcome: "not_sent", why: 'the form is named for what sending it does ("delete")' },
    ];
    renderApp(
      <InputTestResults
        scan={scanWith({
          input_validation: { available: true, findings: 1, detail: "", cases, put_back: ["/settings"] },
        })}
      />,
    );
    const rows = within(screen.getByRole("list", { name: "Input tests" })).getAllByRole("listitem");
    expect(within(rows[0]!).getByText("Accepted")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("Below the minimum")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("17")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("Refused")).toBeInTheDocument();
    expect(within(rows[2]!).getByText("Inconclusive")).toBeInTheDocument();
    // A test that breaks no rule and changed nothing is not a hit, and is not shown as one.
    expect(within(rows[3]!).getByText("No effect")).toBeInTheDocument();
    expect(within(rows[4]!).getByText("Not sent")).toBeInTheDocument();
    expect(screen.getByText(/3 of 5 tests judged; 1 got an answer the page would not give/)).toBeInTheDocument();
    expect(screen.getByText(/2 could not be judged/)).toBeInTheDocument();
    // A form that keeps something got its page's own values back, and the run says so.
    expect(screen.getByText(/Put back after the tests/)).toHaveTextContent("/settings");
  });

  it("says what the page's own script said of a value the server then took", () => {
    const cases: InputTestCase[] = [
      { key: "s", name: "seats", test: "script_required", method: "POST", action: "/api/booking", value: "(empty)", outcome: "accepted", why: "answered 201, as the valid submission was, unrefused", status: 201, page_says: "Between 1 and 8 seats" },
      { key: "g", name: "guest", test: "script_too_long", method: "POST", action: "/api/booking", value: "", outcome: "not_sent", why: "the page was not seen to refuse this value: no rule to test" },
    ];
    renderApp(
      <InputTestResults
        scan={scanWith({ input_validation: { available: true, findings: 1, detail: "", cases } })}
      />,
    );
    const rows = within(screen.getByRole("list", { name: "Input tests" })).getAllByRole("listitem");
    expect(within(rows[0]!).getByText("Empty value, asked of the page")).toBeInTheDocument();
    expect(rows[0]!).toHaveTextContent("the page itself refuses it: “Between 1 and 8 seats”");
    // A value the page takes as well was never sent, and nothing is said of the page.
    expect(within(rows[1]!).getByText("Not sent")).toBeInTheDocument();
    expect(rows[1]!).not.toHaveTextContent("the page itself refuses it");
  });

  it("shows the approver the fields, the POST forms, and every value that is the plan's own", () => {
    renderApp(
      <PlannedInputTests
        plan={{
          input_tests: {
            forms: [
              {
                page: "https://shop.example/signup",
                method: "POST",
                action: "https://shop.example/signup",
                purposes: { age: "an age" },
                samples: { coupon: "XYZ99" },
                cases: [
                  { key: "a", name: "age", test: "below_min" },
                  { key: "a", name: "age", test: "above_max" },
                  { key: "p", name: "plan", test: "not_an_option", value: "enterprise" },
                ],
              },
              { page: "https://shop.example/search", method: "GET", action: "https://shop.example/search", cases: [{ key: "q", name: "q", test: "too_long" }] },
            ],
          },
        }}
      />,
    );
    expect(screen.getByText("Input tests · 4 on 2 forms")).toBeInTheDocument();
    expect(screen.getByText(/Below the minimum, Above the maximum/)).toBeInTheDocument();
    expect(screen.getByText(/\(an age\)/)).toBeInTheDocument();
    // What submitting a POST form does is said where the forms are listed.
    expect(screen.getByRole("note")).toHaveTextContent("1 of these forms is sent by POST: each submission does what the form does");
    expect(screen.getByRole("note")).toHaveTextContent("is put back as its page first showed it once its tests are done");
    // Nothing a model had a say in reaches the target unseen.
    expect(screen.getByText(/coupon = “XYZ99” \(valid sample\); plan = “enterprise” \(Choice not offered\)/)).toBeInTheDocument();
  });

  it("names the fields a plan changes that a visitor could not, and what else it sends", () => {
    renderApp(
      <PlannedInputTests
        plan={{
          input_tests: {
            forms: [
              {
                page: "https://shop.example/cart",
                method: "POST",
                action: "https://shop.example/cart",
                form_tests: ["csrf"],
                cases: [
                  { key: "p", name: "unit_price", test: "hidden_changed" },
                  { key: "r", name: "region", test: "disabled_sent" },
                  { key: "a", name: "amount", test: "zero_amount" },
                ],
              },
            ],
            sweep: ["https://shop.example/cart", "https://shop.example/comments"],
          },
        }}
      />,
    );
    const notes = screen.getAllByRole("note");
    expect(notes).toHaveLength(2);
    // The fields are named: whoever approves sees which price or state is put to the test.
    expect(notes[1]).toHaveTextContent("2 fields the page keeps from its visitor are sent with another value");
    expect(notes[1]).toHaveTextContent("unit_price, region");
    expect(screen.getByText(/Hidden field changed/)).toBeInTheDocument();
    expect(screen.getByText(/Zero amount/)).toBeInTheDocument();
    expect(screen.getByText(/1 form is also sent as another site would send it/)).toBeInTheDocument();
    expect(screen.getByText(/Afterwards up to 2 pages of the target are read once more/)).toBeInTheDocument();
  });

  it("says which tests a plan leaves out, and that the forms are kept for later", () => {
    const held = { page: "https://shop.example/signup", method: "POST", action: "https://shop.example/signup", cases: [{ key: "a", name: "age", test: "below_min" }] };
    renderApp(
      <PlannedInputTests
        plan={{
          input_tests: {
            forms: [{ page: "https://shop.example/search", method: "GET", action: "https://shop.example/search", cases: [{ key: "q", name: "q", test: "too_long" }] }],
            held: [held],
            left_out: [{ key: "a", name: "age", test: "below_min", reason: "the form is sent by POST" }],
          },
        }}
      />,
    );
    expect(screen.queryByRole("note")).not.toBeInTheDocument();
    expect(screen.getByText(/1 test left out: the form is sent by POST\. 1 form is kept with the plan/)).toBeInTheDocument();
  });

  it("shows whoever is asked to approve a plan what the plan says of itself", () => {
    stubApi(() => undefined);
    const scan = {
      ...scanWith({}, { test_classes: ["input_validation"], notes: ["Input tests: 2 of the forms are sent by POST — each submission does what the form does"] }),
      status: "awaiting_approval",
      profile: "full",
      intensity: "active",
      severity_floor: "info",
      blocked_reasons: [],
    } as unknown as Scan;
    const { rerender } = renderApp(<ScanDetailDialog scan={scan} open onOpenChange={() => {}} />);
    expect(within(screen.getByRole("list", { name: "Plan notes" })).getByRole("listitem")).toHaveTextContent(
      "each submission does what the form does",
    );
    // Once it has run, the notes have done their work.
    rerender(<ScanDetailDialog scan={{ ...scan, id: "s9", status: "rejected" } as Scan} open onOpenChange={() => {}} />);
    expect(screen.queryByRole("list", { name: "Plan notes" })).not.toBeInTheDocument();
  });
});

describe("AI agents · an input-test design", () => {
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
    // What of the proposal's own would reach the target is written out.
    expect(within(items[1]!).getByText(/“enterprise” for Choice not offered/)).toBeInTheDocument();
    expect(within(items[0]!).queryByText(/Proposed values/)).not.toBeInTheDocument();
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

describe("scan detail · a specification the scan was served", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends it to the Function Catalog with one click, and says what became of it", async () => {
    const calls = stubApi((method, path) =>
      method === "POST" && path === "/scans/s1/found-spec/import" ? { id: "spec1", function_count: 7 } : undefined,
    );
    renderApp(
      <FoundSpecification
        scan={scanWith({ api_exposure: { available: true, findings: 1, detail: "", spec: "/openapi.json" } })}
      />,
      { permissions: ["scans:run"] },
    );
    expect(screen.getByText("/openapi.json")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Send to Function Catalog" }));
    expect(await screen.findByText(/Its 7 function\(s\) are in the Function Catalog/)).toBeInTheDocument();
    expect(calls).toContain("POST /scans/s1/found-spec/import");
    expect(screen.queryByRole("button", { name: "Send to Function Catalog" })).not.toBeInTheDocument();
  });

  it("shows nothing for a scan that was served none", () => {
    const { container } = renderApp(
      <FoundSpecification scan={scanWith({ api_exposure: { available: true, findings: 0, detail: "" } })} />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});

describe("scan detail · the API calls the scan's browser saw", () => {
  afterEach(() => vi.unstubAllGlobals());

  const crawl = (seen_api?: number) =>
    scanWith({ crawl: { available: true, findings: 0, detail: "", ...(seen_api ? { seen_api } : {}) } });

  it("sends them to the Function Catalog, where each waits for approval", async () => {
    const calls = stubApi((method, path) =>
      method === "POST" && path === "/scans/s1/seen-api/import" ? { id: "spec2", function_count: 9 } : undefined,
    );
    renderApp(<SeenApi scan={crawl(12)} />, { permissions: ["scans:run"] });
    expect(screen.getByText(/no values/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Send to Function Catalog" }));
    expect(await screen.findByText(/9 function\(s\) are in the Function Catalog, waiting for approval/)).toBeInTheDocument();
    expect(calls).toContain("POST /scans/s1/seen-api/import");
    expect(screen.queryByRole("button", { name: "Send to Function Catalog" })).not.toBeInTheDocument();
  });

  it("shows nothing for a scan whose browser saw none, and no button to someone who cannot run scans", () => {
    const { container, unmount } = renderApp(<SeenApi scan={crawl()} />, { permissions: ["scans:run"] });
    expect(container).toBeEmptyDOMElement();
    unmount();
    renderApp(<SeenApi scan={crawl(3)} />, { permissions: ["targets:read"] });
    expect(screen.getByText(/different call\(s\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send to Function Catalog" })).not.toBeInTheDocument();
  });
});
